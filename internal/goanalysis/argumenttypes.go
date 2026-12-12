package goanalysis

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"go/ast"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/davniy/izyan/internal/domain"
	"golang.org/x/tools/go/packages"
)

type ArgumentType struct {
	Site  domain.CallSite `json:"site"`
	Type  string          `json:"type"`
	Shape string          `json:"shape"`
}

type ArgumentTypes struct {
	Packages int            `json:"build_packages"`
	Typed    int            `json:"typed_packages"`
	Calls    []ArgumentType `json:"calls,omitempty"`
	Indirect []string       `json:"indirect,omitempty"`
}

func InspectArgumentTypes(ctx context.Context, dir string, env []string, target, tags string, ref domain.SymbolRef, index int) (ArgumentTypes, error) {
	config := packages.Config{Context: ctx, Dir: dir, Env: env, BuildFlags: []string{"-tags=" + tags},
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedImports | packages.NeedDeps}
	build, err := packages.Load(&config, target)
	if err != nil {
		return ArgumentTypes{}, err
	}
	if len(build) != 1 || build[0].Name != "main" {
		return ArgumentTypes{}, fmt.Errorf("argument measurement requires one main package")
	}
	var result ArgumentTypes
	var selected []string
	var loadErr error
	_, name := splitSymbol(ref.Symbol)
	packages.Visit(build, func(p *packages.Package) bool {
		if loadErr != nil {
			return false
		}
		result.Packages++
		if len(p.Errors) != 0 {
			loadErr = fmt.Errorf("load %s: %s", p.PkgPath, p.Errors[0].Msg)
			return false
		}
		if p.PkgPath == ref.Package {
			selected = append(selected, p.PkgPath)
			return true
		}
		for _, file := range p.GoFiles {
			if err := ctx.Err(); err != nil {
				loadErr = err
				return false
			}
			data, err := os.ReadFile(file)
			if err != nil {
				loadErr = fmt.Errorf("read compiler-selected file for %s: %w", p.PkgPath, err)
				return false
			}
			if bytes.Contains(data, []byte(name)) {
				selected = append(selected, p.PkgPath)
				break
			}
		}
		return true
	}, nil)
	if loadErr != nil || len(selected) == 0 {
		return result, loadErr
	}
	slices.Sort(selected)
	config.Mode = packages.LoadSyntax
	typed, err := packages.Load(&config, selected...)
	if err != nil {
		return result, err
	}
	for _, p := range typed {
		if len(p.Errors) != 0 {
			return result, fmt.Errorf("type-check %s: %s", p.PkgPath, p.Errors[0].Msg)
		}
		if p.IllTyped || p.TypesInfo == nil || len(p.Syntax) == 0 {
			return result, fmt.Errorf("incomplete type information for %s", p.PkgPath)
		}
	}
	paths := make([]string, 0, len(typed))
	for _, p := range typed {
		paths = append(paths, p.PkgPath)
	}
	slices.Sort(paths)
	if !slices.Equal(paths, selected) {
		return result, fmt.Errorf("type analysis returned a different set of packages")
	}
	result.Typed = len(typed)
	var receiver types.Type
	typeName, _ := splitSymbol(ref.Symbol)
	for _, p := range typed {
		if p.PkgPath == ref.Package && typeName != "" {
			if obj := p.Types.Scope().Lookup(typeName); obj != nil {
				receiver = types.NewPointer(obj.Type())
			}
		}
	}
	for _, p := range typed {
		if err := ctx.Err(); err != nil {
			return ArgumentTypes{}, err
		}
		inspectArgumentCalls(&result, dir, p, ref, index, receiver)
	}
	slices.SortFunc(result.Calls, func(a, b ArgumentType) int {
		return cmp.Or(cmp.Compare(a.Site.File, b.Site.File), cmp.Compare(a.Site.Line, b.Site.Line), cmp.Compare(a.Site.Column, b.Site.Column))
	})
	slices.Sort(result.Indirect)
	return result, nil
}

func inspectArgumentCalls(result *ArgumentTypes, dir string, pkg *packages.Package, ref domain.SymbolRef, index int, receiver types.Type) {
	info := pkg.TypesInfo
	typeName, name := splitSymbol(ref.Symbol)
	match := func(expr ast.Expr) bool {
		if !callIsSymbol(info, expr, ref) {
			return false
		}
		return typeName != "" || calleeObject(info, expr).Type().(*types.Signature).Recv() == nil
	}
	known := make(map[*ast.Ident]bool)
	for _, file := range pkg.Syntax {
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			fun := ast.Unparen(call.Fun)
			selector, _ := fun.(*ast.SelectorExpr)
			if _, ok := fun.(*ast.Ident); !ok && selector == nil {
				return true
			}
			if !match(fun) {
				return true
			}
			arg := index
			if selector != nil {
				known[selector.Sel] = true
				if selection := info.Selections[selector]; selection != nil && selection.Kind() == types.MethodExpr {
					arg++
				}
			} else {
				known[fun.(*ast.Ident)] = true
			}
			item := ArgumentType{Site: argumentCallSite(dir, pkg, call), Shape: "unresolved"}
			if arg >= 0 && arg < len(call.Args) {
				if t := info.TypeOf(call.Args[arg]); t != nil {
					item.Type = types.TypeString(t, func(p *types.Package) string { return p.Path() })
					item.Shape = structSliceShape(t, make(map[types.Type]bool))
				}
			}
			result.Calls = append(result.Calls, item)
			return true
		})
	}
	for id := range info.Uses {
		if id.Name == name && !known[id] && match(id) {
			site := argumentCallSite(dir, pkg, id)
			result.Indirect = append(result.Indirect, fmt.Sprintf("%s:%d", site.File, site.Line))
		}
	}
	for selector, selection := range info.Selections {
		if selector.Sel.Name == name && possibleInterfaceCall(selection, receiver) {
			site := argumentCallSite(dir, pkg, selector)
			result.Indirect = append(result.Indirect, fmt.Sprintf("%s:%d", site.File, site.Line))
		}
	}
}

func possibleInterfaceCall(selection *types.Selection, receiver types.Type) bool {
	if selection == nil || receiver == nil {
		return false
	}
	iface, ok := selection.Recv().Underlying().(*types.Interface)
	return ok && types.Implements(receiver, iface)
}

func argumentCallSite(dir string, pkg *packages.Package, node ast.Node) domain.CallSite {
	pos := pkg.Fset.PositionFor(node.Pos(), false)
	file, err := filepath.Rel(dir, pos.Filename)
	if err != nil || strings.HasPrefix(file, ".."+string(filepath.Separator)) {
		file = pkg.PkgPath + "/" + filepath.Base(pos.Filename)
	}
	return domain.CallSite{Package: pkg.PkgPath, File: filepath.ToSlash(file), Line: pos.Line, Column: pos.Column}
}

func structSliceShape(t types.Type, seen map[types.Type]bool) string {
	if seen[t] {
		return "absent"
	}
	seen[t] = true
	switch v := t.Underlying().(type) {
	case *types.Pointer:
		return structSliceShape(v.Elem(), seen)
	case *types.Slice:
		elem := v.Elem().Underlying()
		if pointer, ok := elem.(*types.Pointer); ok {
			elem = pointer.Elem().Underlying()
		}
		if _, ok := elem.(*types.Struct); ok {
			return "present"
		}
		return structSliceShape(v.Elem(), seen)
	case *types.Array:
		return structSliceShape(v.Elem(), seen)
	case *types.Map:
		return structSliceShape(v.Elem(), seen)
	case *types.Struct:
		shape := "absent"
		for i := 0; i < v.NumFields(); i++ {
			switch structSliceShape(v.Field(i).Type(), seen) {
			case "present":
				return "present"
			case "unresolved":
				shape = "unresolved"
			}
		}
		return shape
	case *types.Interface:
		return "unresolved"
	}
	return "absent"
}

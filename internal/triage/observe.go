package triage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"io"
	"io/fs"
	"math"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	readMaxLines       = 240
	readMaxBytes       = 64 << 10
	readMaxLineBytes   = 512
	scanMaxFileBytes   = 16 << 20
	scanMaxLineBytes   = 4 << 20
	searchMaxHits      = 200
	searchMaxSubject   = 200
	symbolMaxHits      = 100
	fetchMaxBytes      = 256 << 10
	scanCtxCheckEvery  = 64
	moduleScopePrefix  = "module:"
	searchIncompleteLn = "incomplete: %d files could not be scanned"
)

// FetchClient performs allowlisted advisory-reference fetches. It is a
// package variable so tests and the runner can share one bounded client.
var FetchClient = &http.Client{Timeout: 20 * time.Second}

var (
	htmlScriptRE = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`)
	htmlStyleRE  = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style\s*>`)
	htmlTagRE    = regexp.MustCompile(`(?is)<[^>]*>`)
)

// Env is the snapshot and advisory context of one measurement.
type Env struct {
	Repo         string
	snapshotRoot string
	CacheDir     string
	Sources      *ModuleSources
	Advisory     *Advisory
	// GoVersion is the exact release the ticket states, the caller supplies,
	// or the distribution's Go binary measures (bare 1.N.P), the measured
	// product release for stdlib version facts. Empty when no single release
	// was stated; the go.mod directives are then the only version evidence.
	GoVersion string
	// GoVersionSource names where GoVersion came from. The binary source
	// makes the toolchain fact report the distribution measurement; every
	// other value (ticket, metadata, or empty) keeps the declared-release
	// wording.
	GoVersionSource string
	// ToolchainLimitation is a distribution-scan limitation (disagreeing
	// releases, excluded binaries, or a bound hit). It is appended to the
	// toolchain fact's limitation line.
	ToolchainLimitation string
	// Govulncheck configures the call-graph measurement of this case.
	Govulncheck GovulncheckConfig
	// GovulncheckScan is the scan measured before the session. The two
	// govulncheck checks read it; observations re-execute through the cache.
	GovulncheckScan    *GovulncheckScan
	buildAdvisoryAlias *buildAdvisoryAlias
	buildPackagePaths  []string
	buildStdlibPaths   []string
	// Graph is the module graph loaded once before the session. The policy
	// reads vendoring and module ownership from it; it is never reconstructed
	// per policy call.
	Graph *ModuleGraph
	// Shipped is the measured first-party closure of the product's main
	// packages. nil, incomplete or rootless leaves first_party unrestricted.
	Shipped *Shipped
	// entryScoped restricts a verification to one advisory entry: the target
	// counts as a candidate but never as a stamp the caller can force. The
	// fields are runtime-only; the zero value is unrestricted.
	entryScoped bool
	entryTarget int
	// binderTrusted marks a verification whose declaration binder ran in this
	// replay. A direct CheckClaim caller has no such measurement and must not
	// inherit a stale binder owner.
	binderTrusted bool
}

// Coverage reports how many files a scan attempted and how many it could not
// read. Skipped files make a negative (absence) measurement incomplete.
type Coverage struct {
	Files   int `json:"files"`
	Skipped int `json:"skipped"`
}

// Hit is one line-level measurement of the snapshot.
type Hit struct {
	Path string
	Line int
	Text string
}

// ExecuteObservation runs one bounded measurement over the snapshot and
// returns its canonical result text and the SHA-256 of that text.
func ExecuteObservation(ctx context.Context, env Env, kind ObservationKind, args map[string]any) (result, hash string, err error) {
	return executeObservation(ctx, env, kind, args, nil)
}

// ObservationFocus is the optional byte span of the reaching call a seeded
// read centers on. The executor clips a long line around the call instead of
// from its start; path, start, end and the replay of those arguments are
// unchanged. The span is serialized with the observation so a JSON round trip
// replays the same canonical bytes.
func executeObservation(ctx context.Context, env Env, kind ObservationKind, args map[string]any, focus *ObservationFocus) (result, hash string, err error) {
	var text string
	switch kind {
	case KindRead:
		text, err = executeRead(ctx, env, args, focus)
	case KindSearch:
		text, err = executeSearch(ctx, env, args)
	case KindSymbols:
		text, err = executeSymbols(ctx, env, args)
	case KindModules:
		text, err = executeModules(env.Repo, env.Advisory, args)
	case KindFixCheck:
		text, err = executeFixCheck(ctx, env, args)
	case KindReleaseCheck:
		text, err = executeReleaseCheck(ctx, env, args)
	case KindGenerated:
		text, err = executeGenerated(ctx, env, args)
	case KindToolchain:
		text, err = executeToolchain(env, args)
	case KindGovulncheck:
		text, err = executeGovulncheck(env)
	case KindFetch:
		text, err = executeFetch(ctx, env, args)
	default:
		return "", "", fmt.Errorf("observation: unknown kind %q", kind)
	}
	if err != nil {
		return "", "", err
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	return text, obsHashText(text), nil
}

// executeGovulncheck renders the case's measured scan. A tool request or a
// verification replay never schedules a new scan: an OK scan is re-parsed from
// the raw stream recorded for this case, and a measured failure is rendered
// from its status. Without a measured scan the request is an error, which is
// the same fact an off-mode run reports to the model.
func executeGovulncheck(env Env) (string, error) {
	scan := env.GovulncheckScan
	if scan == nil {
		return "", fmt.Errorf("%s", govulncheckUnavailableReason)
	}
	if scan.Status != govulncheckStatusOK {
		return RenderGovulncheck(env.Advisory, scan), nil
	}
	// A scan shared through a flight may have been measured into another
	// cache directory; replay the owner's raw stream, not the caller's empty
	// one.
	cacheDir := scan.cacheDir
	if cacheDir == "" {
		cacheDir = env.CacheDir
	}
	replayed, err := readGovulncheckStreamCache(cacheDir, scan.cacheKey, env.Repo, scan.ToolVersion, scan.GoVersion)
	if err != nil {
		// An invalid or unreadable entry is not a measurement. Report it on
		// the replay error path; never return text that the stale in-memory
		// scan could make look like evidence.
		return "", err
	}
	return RenderGovulncheck(env.Advisory, replayed), nil
}

// ReplayObservation recomputes an observation. Fetch replays from the body
// cache, so a reference that disappears from the network still verifies.
func ReplayObservation(ctx context.Context, env Env, o Observation) (string, error) {
	switch o.Kind {
	case kindPackageGraph:
		return replayPackageGraph(ctx, env, o.Args)
	case KindRead, KindSearch, KindSymbols, KindModules, KindFixCheck, KindReleaseCheck, KindGenerated, KindToolchain, KindGovulncheck, KindFetch:
		focus := o.Focus
		if focus == nil {
			// In-memory seed observations from before the span was serialized
			// still carry it in their presentation metadata.
			focus = o.readMeta.readFocus()
		}
		result, _, err := executeObservation(ctx, env, o.Kind, o.Args, focus)
		return result, err
	default:
		return "", fmt.Errorf("observation: unknown kind %q", o.Kind)
	}
}

// SearchHits returns every literal substring hit in scope, sorted by path and
// line. The presentation cap (200) is applied by ExecuteObservation.
func SearchHits(ctx context.Context, env Env, scope Scope, subject string) ([]Hit, Coverage, error) {
	if err := validateSearchSubject(subject); err != nil {
		return nil, Coverage{}, err
	}
	targets, err := scopeTargets(ctx, env, scope, "search")
	if err != nil {
		return nil, Coverage{}, err
	}
	var hits []Hit
	cov := Coverage{Files: len(targets)}
	for i, target := range targets {
		if i%scanCtxCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return nil, cov, err
			}
		}
		fileHits, ok := searchTarget(target, subject)
		if !ok {
			cov.Skipped++
			continue
		}
		hits = append(hits, fileHits...)
	}
	if err := ctx.Err(); err != nil {
		return nil, cov, err
	}
	sortHits(hits)
	return hits, cov, nil
}

// DeclarationHits returns Go declarations named subject in scope, sorted by
// path and line. An unqualified subject matches any declared name. A
// qualified subject never matches a bare function: T.M requires a method M on
// receiver base type T, and pkg.T.M uses the last two segments.
func DeclarationHits(ctx context.Context, env Env, scope Scope, subject string) ([]Hit, Coverage, error) {
	if err := validateSymbolSubject(subject); err != nil {
		return nil, Coverage{}, err
	}
	targets, err := scopeTargets(ctx, env, scope, "symbols")
	if err != nil {
		return nil, Coverage{}, err
	}
	var goTargets []scanTarget
	for _, target := range targets {
		if strings.HasSuffix(target.display, ".go") {
			goTargets = append(goTargets, target)
		}
	}
	query := newSymbolQuery(subject)
	var hits []Hit
	cov := Coverage{Files: len(goTargets)}
	for i, target := range goTargets {
		if i%scanCtxCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return nil, cov, err
			}
		}
		fileHits, ok := symbolTarget(target, query)
		if !ok {
			cov.Skipped++
			continue
		}
		hits = append(hits, fileHits...)
	}
	if err := ctx.Err(); err != nil {
		return nil, cov, err
	}
	sortHits(hits)
	return hits, cov, nil
}

// releaseDeclarationHits scans the published copy of module@version for
// declarations of subject: the complete module a vendored product pruned.
func releaseDeclarationHits(ctx context.Context, dir, module, version, subject string) ([]Hit, Coverage, error) {
	if err := validateSymbolSubject(subject); err != nil {
		return nil, Coverage{}, err
	}
	targets, err := dirTargets(ctx, dir, "rel:"+module+"@"+version+"/", func(rel string) bool {
		return strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")
	})
	if err != nil {
		return nil, Coverage{}, err
	}
	query := newSymbolQuery(subject)
	var hits []Hit
	cov := Coverage{Files: len(targets)}
	for i, target := range targets {
		if i%scanCtxCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return nil, cov, err
			}
		}
		fileHits, ok := symbolTarget(target, query)
		if !ok {
			cov.Skipped++
			continue
		}
		hits = append(hits, fileHits...)
	}
	if err := ctx.Err(); err != nil {
		return nil, cov, err
	}
	sortHits(hits)
	return hits, cov, nil
}

// scanTarget is one file a scope expanded to: path is the filesystem
// location, display is the canonical path printed in results.
type scanTarget struct {
	path    string
	display string
}

func scopeTargets(ctx context.Context, env Env, scope Scope, op string) ([]scanTarget, error) {
	root, prefix, isModule, err := resolveScope(env, scope, op)
	if err != nil {
		return nil, err
	}
	targets, err := dirTargets(ctx, root, prefix, func(rel string) bool {
		if isModule {
			return strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")
		}
		if !scopeAccepts(scope, rel) {
			return false
		}
		// The shipped closure narrows first_party to the directories that
		// ship. Every other scope keeps the whole tree.
		if scope == ScopeFirstParty && env.Shipped.Restricted() {
			return env.Shipped.Dirs[path.Dir(rel)]
		}
		return true
	})
	if err != nil && ctx.Err() == nil {
		return nil, fmt.Errorf("scope %s: %w", scope, err)
	}
	return targets, err
}

// dirTargets walks one directory tree and returns every regular file accept
// lets through, with display paths prefixed by prefix. It is the walk behind
// every scope and behind the direct scans of a published module copy.
func dirTargets(ctx context.Context, root, prefix string, accept func(rel string) bool) ([]scanTarget, error) {
	var targets []scanTarget
	seen := 0
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		if seen%scanCtxCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		seen++
		if d.Type()&fs.ModeSymlink != 0 || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !accept(rel) {
			return nil
		}
		targets = append(targets, scanTarget{path: path, display: prefix + rel})
		return nil
	})
	if walkErr != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, walkErr
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].display < targets[j].display })
	return targets, nil
}

// resolveScope expands a scope to its filesystem root and the canonical path
// prefix of every hit. Module scopes resolve through env.Sources.
func resolveScope(env Env, scope Scope, op string) (root, prefix string, isModule bool, err error) {
	switch scope {
	case ScopeFirstParty, ScopeAllGo, ScopeVendor, ScopeRepo:
		return evalScopeRoot(env.Repo)
	}
	modPath, ok := moduleScopePath(scope)
	if !ok {
		return "", "", false, fmt.Errorf("%s: unknown scope %q", op, scope)
	}
	if env.Sources == nil {
		return "", "", false, moduleUnavailable(modPath)
	}
	dir, version, ok := env.Sources.Resolve(modPath)
	if !ok {
		return "", "", false, moduleUnavailable(modPath)
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", "", false, moduleUnavailable(modPath)
	}
	return resolved, "mod:" + modPath + "@" + version + "/", true, nil
}

func evalScopeRoot(repo string) (root, prefix string, isModule bool, err error) {
	if strings.TrimSpace(repo) == "" {
		return "", "", false, fmt.Errorf("repo path is empty")
	}
	resolved, err := filepath.EvalSymlinks(repo)
	if err != nil {
		// Let the walk report the underlying error with its path.
		return repo, "", false, nil
	}
	return resolved, "", false, nil
}

func moduleUnavailable(modPath string) error {
	return fmt.Errorf("module source unavailable for %s; rerun with --download-modules", modPath)
}

func moduleScopePath(scope Scope) (string, bool) {
	raw := string(scope)
	if !strings.HasPrefix(raw, moduleScopePrefix) {
		return "", false
	}
	path := strings.TrimSpace(strings.TrimPrefix(raw, moduleScopePrefix))
	return path, path != ""
}

func validScope(scope Scope) bool {
	if scope.Valid() {
		return true
	}
	_, ok := moduleScopePath(scope)
	return ok
}

func scopeAccepts(scope Scope, rel string) bool {
	segs := strings.Split(rel, "/")
	if len(segs) == 0 {
		return false
	}
	base := segs[len(segs)-1]
	isGo := strings.HasSuffix(base, ".go")
	underVendor := false
	underTestdata := false
	for _, seg := range segs[:len(segs)-1] {
		switch seg {
		case "vendor":
			underVendor = true
		case "testdata":
			underTestdata = true
		}
	}
	switch scope {
	case ScopeFirstParty:
		return isGo && !underVendor && !underTestdata && !strings.HasSuffix(base, "_test.go")
	case ScopeAllGo:
		return isGo
	case ScopeVendor:
		return isGo && len(segs) > 1 && segs[0] == "vendor"
	case ScopeRepo:
		return true
	}
	return false
}

// searchTarget scans one file line by line. It reports ok=false when the file
// cannot be read, exceeds the 16 MiB cap, or a line exceeds the scanner
// buffer; such a file counts as skipped, not as a negative fact.
func searchTarget(target scanTarget, subject string) ([]Hit, bool) {
	info, err := os.Stat(target.path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return nil, false
	}
	f, err := os.Open(target.path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), scanMaxLineBytes)
	var hits []Hit
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if strings.Contains(line, subject) {
			hits = append(hits, Hit{Path: target.display, Line: lineNo, Text: line})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, false
	}
	return hits, true
}

type symbolQuery struct {
	parts []string
}

func newSymbolQuery(subject string) symbolQuery {
	return symbolQuery{parts: strings.Split(subject, ".")}
}

func (q symbolQuery) qualified() bool {
	return len(q.parts) > 1
}

func symbolTarget(target scanTarget, query symbolQuery) ([]Hit, bool) {
	info, err := os.Stat(target.path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
		return nil, false
	}
	src, err := os.ReadFile(target.path)
	if err != nil {
		return nil, false
	}
	fset := token.NewFileSet()
	file, parseErr := parser.ParseFile(fset, target.display, src, parser.SkipObjectResolution)
	if parseErr != nil || file == nil {
		return nil, false
	}
	lines := strings.Split(string(src), "\n")
	var hits []Hit
	matchName := func(name string) bool {
		if name == "" {
			return false
		}
		// A qualified subject names a method; non-method declarations only
		// answer an unqualified subject.
		return !query.qualified() && name == query.parts[0]
	}
	matchFunc := func(decl *ast.FuncDecl) bool {
		if decl.Name == nil {
			return false
		}
		if !query.qualified() {
			return decl.Name.Name == query.parts[0]
		}
		isMethod := decl.Recv != nil && len(decl.Recv.List) > 0
		if !isMethod {
			// A qualified subject never matches a bare function.
			return false
		}
		recvType := query.parts[len(query.parts)-2]
		method := query.parts[len(query.parts)-1]
		if decl.Name.Name != method {
			return false
		}
		return receiverBase(decl.Recv.List[0].Type) == recvType
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if matchFunc(d) {
				hits = append(hits, declHit(fset, lines, target.display, d.Pos()))
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name != nil && matchName(s.Name.Name) {
						hits = append(hits, declHit(fset, lines, target.display, s.Pos()))
					}
					// A method declared in an interface is a declaration of
					// that name too; without it an interface method line
					// would read as a call site.
					if iface, ok := s.Type.(*ast.InterfaceType); ok {
						for _, field := range iface.Methods.List {
							for _, n := range field.Names {
								if n != nil && matchName(n.Name) {
									hits = append(hits, declHit(fset, lines, target.display, n.Pos()))
								}
							}
						}
					}
				case *ast.ValueSpec:
					for _, n := range s.Names {
						if n != nil && matchName(n.Name) {
							hits = append(hits, declHit(fset, lines, target.display, n.Pos()))
						}
					}
				}
			}
		}
	}
	return hits, true
}

// receiverBase strips pointer, generic instantiation and parentheses from a
// method receiver expression.
func receiverBase(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverBase(e.X)
	case *ast.IndexExpr:
		return receiverBase(e.X)
	case *ast.IndexListExpr:
		return receiverBase(e.X)
	case *ast.ParenExpr:
		return receiverBase(e.X)
	case *ast.Ident:
		return e.Name
	}
	return ""
}

func declHit(fset *token.FileSet, lines []string, display string, pos token.Pos) Hit {
	line := fset.Position(pos).Line
	text := ""
	if line >= 1 && line <= len(lines) {
		text = strings.TrimSpace(strings.TrimSuffix(lines[line-1], "\r"))
	}
	return Hit{Path: display, Line: line, Text: text}
}

func executeRead(ctx context.Context, env Env, args map[string]any, focus *ObservationFocus) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	rawPath, ok := obsArgString(args, "path")
	if !ok || rawPath == "" {
		return "", fmt.Errorf("read: path is required")
	}
	start, ok := obsArgInt(args, "start")
	if !ok || start < 1 {
		return "", fmt.Errorf("read: start must be a positive line number")
	}
	end, ok := obsArgInt(args, "end")
	if !ok || end < start {
		return "", fmt.Errorf("read: end must be >= start")
	}
	if end-start+1 > readMaxLines {
		return "", fmt.Errorf("read: %d lines requested, max %d", end-start+1, readMaxLines)
	}

	var (
		clean   string
		full    string
		display string
	)
	moduleArg, _ := obsArgString(args, "module")
	moduleArg = strings.TrimSpace(moduleArg)
	if moduleArg != "" {
		if env.Sources == nil {
			return "", moduleUnavailable(moduleArg)
		}
		dir, version, found := env.Sources.Resolve(moduleArg)
		if !found {
			return "", moduleUnavailable(moduleArg)
		}
		root, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return "", moduleUnavailable(moduleArg)
		}
		clean, full, err = containedPath(root, rawPath)
		if err != nil {
			return "", fmt.Errorf("read: %w", err)
		}
		display = "mod:" + moduleArg + "@" + version + "/" + filepath.ToSlash(clean)
	} else {
		var err error
		clean, full, err = snapshotPath(env.Repo, rawPath)
		if err != nil {
			return "", fmt.Errorf("read: %w", err)
		}
		display = filepath.ToSlash(clean)
	}

	f, err := os.Open(full)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", display, err)
	}
	defer f.Close()

	var b strings.Builder
	fmt.Fprintf(&b, "read %s:%d-%d", display, start, end)
	reader := bufio.NewReaderSize(f, 64*1024)
	lineNo := 0
	contentBytes := 0
	offset := 0
	for lineNo < end {
		if lineNo%scanCtxCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return "", err
			}
		}
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			lineNo++
			lineStart := offset
			offset += len(line)
			line = strings.TrimSuffix(line, "\n")
			line = strings.TrimSuffix(line, "\r")
			if lineNo >= start {
				text := clipReadLine(line)
				if focus != nil && focus.Line == lineNo {
					text = clipReadLineAround(line, focus.Start-lineStart, focus.End-lineStart)
				}
				// A focused read measures the window it returns, so a long
				// line cannot reject the whole seeded read before the call.
				measured := len(line)
				if focus != nil {
					measured = len(text)
				}
				contentBytes += measured
				if contentBytes > readMaxBytes {
					return "", fmt.Errorf("read %s: selected lines exceed %d bytes", display, readMaxBytes)
				}
				b.WriteByte('\n')
				b.WriteString(strconv.Itoa(lineNo))
				b.WriteString(": ")
				b.WriteString(text)
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			return "", fmt.Errorf("read %s: %w", display, readErr)
		}
	}
	return b.String(), nil
}

// clipReadLine cuts a line longer than 512 bytes with a trailing ellipsis so
// the canonical view stays readable. Quote checks use the file bytes, never
// this view.
func clipReadLine(line string) string {
	if len(line) <= readMaxLineBytes {
		return line
	}
	return truncateUTF8(line, readMaxLineBytes) + "…"
}

// clipReadLineAround keeps a source window around a call's byte span in the
// line, so the call is visible even when it starts after the ordinary clip.
// It is used only by a seeded reaching read; the non-focused view keeps the
// from-start clip. The call span is reserved first: leading context is added
// only from the room the span leaves.
func clipReadLineAround(line string, start, end int) string {
	if len(line) <= readMaxLineBytes {
		return line
	}
	if start < 0 {
		start = 0
	}
	if end > len(line) {
		end = len(line)
	}
	if start >= len(line) || end <= start {
		return clipReadLine(line)
	}
	var low, high int
	if end-start >= readMaxLineBytes {
		// The call alone fills the window; show its start rather than losing
		// it to the surrounding text.
		low, high = start, start+readMaxLineBytes
	} else {
		const lead = 32
		low = start - lead
		if low < 0 {
			low = 0
		}
		high = low + readMaxLineBytes
		if high < end {
			// The span needs more room than the lead leaves; give it the
			// window and shift the start forward.
			high = end
			low = high - readMaxLineBytes
		}
		if high > len(line) {
			high = len(line)
			low = high - readMaxLineBytes
		}
		if low < 0 {
			low = 0
		}
	}
	if high > len(line) {
		high = len(line)
	}
	for low > 0 && low < len(line) && !utf8.RuneStart(line[low]) {
		low--
	}
	for high < len(line) && !utf8.RuneStart(line[high]) {
		high--
	}
	if high <= low {
		return clipReadLine(line)
	}
	var b strings.Builder
	if low > 0 {
		b.WriteString("…")
	}
	b.WriteString(line[low:high])
	if high < len(line) {
		b.WriteString("…")
	}
	return b.String()
}

func executeSearch(ctx context.Context, env Env, args map[string]any) (string, error) {
	subject, ok := obsArgString(args, "subject")
	if !ok {
		return "", fmt.Errorf("search: subject is required")
	}
	rawScope, _ := obsArgString(args, "scope")
	scope := Scope(rawScope)
	hits, cov, err := SearchHits(ctx, env, scope, subject)
	if err != nil {
		return "", err
	}
	reported := hits
	if len(reported) > searchMaxHits {
		reported = reported[:searchMaxHits]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "search %s scope=%s hits=%d files=%d skipped=%d", subject, scope, len(reported), cov.Files, cov.Skipped)
	for _, hit := range reported {
		fmt.Fprintf(&b, "\n%s:%d: %s", hit.Path, hit.Line, hit.Text)
	}
	if len(hits) > searchMaxHits {
		b.WriteString("\n... truncated")
	}
	writeIncomplete(&b, cov)
	return b.String(), nil
}

func executeSymbols(ctx context.Context, env Env, args map[string]any) (string, error) {
	subject, ok := obsArgString(args, "subject")
	if !ok {
		return "", fmt.Errorf("symbols: subject is required")
	}
	rawScope, _ := obsArgString(args, "scope")
	scope := Scope(rawScope)
	hits, cov, err := DeclarationHits(ctx, env, scope, subject)
	if err != nil {
		return "", err
	}
	reported := hits
	if len(reported) > symbolMaxHits {
		reported = reported[:symbolMaxHits]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "symbols %s scope=%s decls=%d files=%d skipped=%d", subject, scope, len(reported), cov.Files, cov.Skipped)
	for _, hit := range reported {
		fmt.Fprintf(&b, "\n%s:%d: %s", hit.Path, hit.Line, hit.Text)
	}
	if len(hits) > symbolMaxHits {
		b.WriteString("\n... truncated")
	}
	writeIncomplete(&b, cov)
	return b.String(), nil
}

func writeIncomplete(b *strings.Builder, cov Coverage) {
	if cov.Skipped > 0 {
		fmt.Fprintf(b, "\n"+searchIncompleteLn, cov.Skipped)
	}
}

func executeModules(repo string, adv *Advisory, args map[string]any) (string, error) {
	pathArg, _ := obsArgString(args, "path")
	pathArg = strings.TrimSpace(pathArg)
	if pathArg == stdlibPackage {
		// The standard library is not a selected module and is never absent
		// from the build; its version is the measured toolchain.
		return "modules stdlib\nstandard library; use the toolchain observation for its version", nil
	}
	graph, err := LoadModuleGraph(repo)
	if err != nil {
		return "", err
	}
	if len(graph.Modules) == 0 {
		return "", fmt.Errorf("modules: empty module graph")
	}

	var b strings.Builder
	header := "all"
	if pathArg != "" {
		header = pathArg
	}
	fmt.Fprintf(&b, "modules %s", header)
	if pathArg != "" {
		var found bool
		for _, m := range graph.Modules {
			if m.Path != pathArg {
				continue
			}
			found = true
			fmt.Fprintf(&b, "\n%s %s %s", m.Path, m.Version, ClassifyVersion(adv, m.Path, m.Version))
		}
		if !found {
			if graph.MainPath == pathArg {
				fmt.Fprintf(&b, "\n%s (main module) unknown", pathArg)
			} else {
				fmt.Fprintf(&b, "\n%s absent unknown", pathArg)
			}
		}
		return b.String(), nil
	}

	for _, m := range graph.Modules {
		fmt.Fprintf(&b, "\n%s %s %s", m.Path, m.Version, ClassifyVersion(adv, m.Path, m.Version))
	}
	if adv != nil {
		pkgs := map[string]bool{}
		for _, p := range adv.GoPackages() {
			// The standard library is not a dependency module and is never
			// absent from the build: its version is the measured toolchain.
			if pkg := strings.TrimSpace(p.Package); pkg != "" && pkg != stdlibPackage {
				pkgs[pkg] = true
			}
		}
		names := make([]string, 0, len(pkgs))
		for name := range pkgs {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if m, ok := graph.Lookup(name); ok {
				fmt.Fprintf(&b, "\n%s present %s", name, m.Version)
			} else if graph.MainPath == name {
				fmt.Fprintf(&b, "\n%s present (main module)", name)
			} else {
				fmt.Fprintf(&b, "\n%s absent", name)
			}
		}
	}
	return b.String(), nil
}

const (
	fixCheckMaxSymbols       = 20
	fixCheckIdentical        = "identical"
	fixCheckDiffers          = "differs"
	fixCheckMissingInstalled = "missing-installed"
	fixCheckMissingFixed     = "missing-fixed"
	fixCheckUnknown          = "unknown"
)

// fixCheckSymbol is one advisory symbol split into the declared name and, for
// a type-qualified symbol such as T.M, the receiver base type.
type fixCheckSymbol struct {
	name string
	recv string
}

func newFixCheckSymbol(raw string) fixCheckSymbol {
	raw = strings.TrimSpace(raw)
	parts := strings.Split(raw, ".")
	sym := fixCheckSymbol{name: parts[len(parts)-1]}
	if len(parts) > 1 {
		sym.recv = parts[len(parts)-2]
	}
	return sym
}

// fixCheckSymbolResult is one compared symbol and the file it was read from.
type fixCheckSymbolResult struct {
	symbol string
	status string
	file   string
}

// fixCheckResult is the comparison of one module's advisory symbols between
// the installed version and the first fixed release.
type fixCheckResult struct {
	module    string
	installed string
	fixed     string
	status    string
	symbols   []fixCheckSymbolResult
	note      string
}

// executeFixCheck compares the advisory symbols of one module between the
// installed source and the source of the first fixed release the advisory
// names. A pseudo-version pinned at the fix commit classifies as affected by
// semver while its declarations are already identical to the fixed release.
func executeFixCheck(ctx context.Context, env Env, args map[string]any) (string, error) {
	module, ok := obsArgString(args, "module")
	module = strings.TrimSpace(module)
	if !ok || module == "" {
		return "", fmt.Errorf("fixcheck: module is required")
	}
	if !validModulePath(module) {
		return "", fmt.Errorf("fixcheck: %q is not a module path", module)
	}
	res, err := measureFixCheck(ctx, env, module)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "fixcheck %s installed=%s fixed=%s status=%s",
		res.module, res.installed, res.fixed, res.status)
	for _, sym := range res.symbols {
		file := sym.file
		if file == "" {
			file = "none"
		}
		fmt.Fprintf(&b, "\n%s: %s (%s)", sym.symbol, sym.status, file)
	}
	if res.status == fixCheckUnknown && res.note != "" {
		b.WriteString("\nnote: ")
		b.WriteString(res.note)
	}
	return b.String(), nil
}

// measureFixCheck locates the declaration of every advisory symbol in the
// installed and the fixed source and compares its text. A missing source or a
// missing symbol never fails: it makes the overall status unknown.
func measureFixCheck(ctx context.Context, env Env, module string) (fixCheckResult, error) {
	res := fixCheckResult{module: module, installed: "unknown", fixed: "unknown", status: fixCheckUnknown}
	graph, _ := LoadModuleGraph(env.Repo)
	installedDir, installedVersion, installedOK := fixCheckInstalledSource(env, graph, module)
	if installedVersion != "" {
		res.installed = installedVersion
	}
	fixedDir, fixedVersion, fixedOK := fixCheckFixedSource(env, module)
	if fixedVersion == "" && installedVersion != "" {
		fixedVersion = fixedReleaseFor(env.Advisory, graph, module, installedVersion)
	}
	if fixedVersion != "" {
		res.fixed = fixedVersion
	}
	if !installedOK {
		res.note = fmt.Sprintf("installed source unavailable for %s@%s", module, res.installed)
		return res, nil
	}
	if !fixedOK {
		if fixedVersion != "" {
			res.note = fmt.Sprintf("fixed source unavailable for %s@%s; rerun with --download-modules", module, fixedVersion)
		} else {
			res.note = fmt.Sprintf("advisory names no fixed release above %s for %s", res.installed, module)
		}
		return res, nil
	}
	// The unit of comparison is the vulnerable package, not the advisory
	// symbol: a fix usually lands in a callee (yaml.v3 fixed CVE-2022-28948 in
	// decode.go while the listed entry point `Unmarshal` never changed), so
	// identical entry-point text proves nothing. Identical means every non-test
	// Go file of the package is byte-identical to the fixed release.
	packages := fixCheckPackages(ctx, env.Advisory, graph, module, installedDir)
	if len(packages) == 0 {
		res.note = fmt.Sprintf("advisory names no import path or declared symbol for %s", module)
		return res, nil
	}
	compared, differing, missing, unreadable := 0, 0, 0, 0
	for _, rel := range packages {
		if err := ctx.Err(); err != nil {
			return fixCheckResult{}, err
		}
		installedFiles, installedOK := fixCheckPackageFiles(installedDir, rel)
		fixedFiles, fixedOK := fixCheckPackageFiles(fixedDir, rel)
		line := fixCheckSymbolResult{symbol: fixCheckDisplay(module, rel)}
		switch {
		case installedOK && fixedOK:
			changed, complete := fixCheckPackageDiff(installedDir, fixedDir, rel, installedFiles, fixedFiles)
			switch {
			case len(changed) > 0:
				line.status = fixCheckDiffers
				line.file = strings.Join(changed, ", ")
				differing++
			case complete:
				line.status = fixCheckIdentical
				line.file = fmt.Sprintf("%d files", len(installedFiles))
				compared++
			default:
				// A package whose files could not all be read was not
				// measured; it can never count as identical.
				line.status = fixCheckUnknown
				line.file = "unreadable file"
				unreadable++
			}
		case installedOK:
			missing++
			line.status = fixCheckMissingFixed
			line.file = fmt.Sprintf("%d files", len(installedFiles))
		case fixedOK:
			missing++
			line.status = fixCheckMissingInstalled
			line.file = fmt.Sprintf("%d files", len(fixedFiles))
		default:
			missing++
			line.status = fixCheckMissingInstalled
		}
		res.symbols = append(res.symbols, line)
	}
	switch {
	case differing > 0:
		res.status = fixCheckDiffers
	case compared > 0 && missing == 0 && unreadable == 0:
		res.status = fixCheckIdentical
	default:
		switch {
		case unreadable > 0:
			res.note = fmt.Sprintf("%d of %d vulnerable packages could not be read", unreadable, len(packages))
		case compared == 0:
			res.note = "no vulnerable package of the advisory was found in both the installed and the fixed source"
		default:
			res.note = fmt.Sprintf("%d of %d vulnerable packages are missing from one of the two versions", missing, len(packages))
		}
	}
	return res, nil
}

// executeReleaseCheck compares every advisory package of one module between
// the snapshot's vendor tree and the published release at the installed
// version. Only a copy the module author published counts: the vendor tree,
// the advisory module sources and a replacement are never the comparison.
func executeReleaseCheck(ctx context.Context, env Env, args map[string]any) (string, error) {
	module, ok := obsArgString(args, "module")
	module = strings.TrimSpace(module)
	if !ok || module == "" {
		return "", fmt.Errorf("releasecheck: module is required")
	}
	if !validModulePath(module) {
		return "", fmt.Errorf("releasecheck: %q is not a module path", module)
	}
	res, err := measureReleaseCheck(ctx, env, module)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "releasecheck %s installed=%s status=%s", res.module, res.installed, res.status)
	for _, pkg := range res.symbols {
		detail := pkg.file
		if detail == "" {
			detail = "none"
		}
		fmt.Fprintf(&b, "\n%s: %s (%s)", pkg.symbol, pkg.status, detail)
	}
	if res.status == fixCheckUnknown && res.note != "" {
		b.WriteString("\nnote: ")
		b.WriteString(res.note)
	}
	return b.String(), nil
}

// measureReleaseCheck compares the advisory packages of module between
// <repo>/vendor/<module> and the published copy of the selected version. A
// missing side, an unreadable file or a package the advisory names but the
// module does not carry never becomes identical.
func measureReleaseCheck(ctx context.Context, env Env, module string) (fixCheckResult, error) {
	res := fixCheckResult{module: module, installed: "unknown", status: fixCheckUnknown}
	if err := ctx.Err(); err != nil {
		return fixCheckResult{}, err
	}
	graph, err := LoadModuleGraph(env.Repo)
	if err != nil {
		res.note = "module graph: " + err.Error()
		return res, nil
	}
	if !graph.Vendored {
		res.note = fmt.Sprintf("snapshot is not vendored; %s has no vendor source", module)
		return res, nil
	}
	installed := fixCheckGraphVersion(graph, module)
	if installed != "" {
		res.installed = installed
	}
	if installed == "" {
		res.note = fmt.Sprintf("module %s is not selected in the module graph", module)
		return res, nil
	}
	vendorDir := filepath.Join(env.Repo, "vendor", filepath.FromSlash(module))
	if !isSourceDir(vendorDir) {
		res.note = fmt.Sprintf("vendor source unavailable for %s@%s", module, installed)
		return res, nil
	}
	releaseDir, ok := env.Sources.ReleaseDir(module, installed)
	if !ok {
		res.note = fmt.Sprintf("published release %s@%s is unavailable; rerun with --download-modules", module, installed)
		return res, nil
	}
	packages := releaseCheckPackages(env.Advisory, graph, module)
	if len(packages) == 0 {
		res.note = fmt.Sprintf("advisory names no package of %s", module)
		return res, nil
	}
	compared, differing, unavailable, unreadable := 0, 0, 0, 0
	for _, rel := range packages {
		if err := ctx.Err(); err != nil {
			return fixCheckResult{}, err
		}
		vendorFiles, vendorOK := fixCheckPackageFiles(vendorDir, rel)
		releaseFiles, releaseOK := fixCheckPackageFiles(releaseDir, rel)
		line := fixCheckSymbolResult{symbol: fixCheckDisplay(module, rel)}
		switch {
		case vendorOK && releaseOK:
			changed, complete := fixCheckPackageDiff(vendorDir, releaseDir, rel, vendorFiles, releaseFiles)
			switch {
			case len(changed) > 0:
				line.status = fixCheckDiffers
				line.file = strings.Join(changed, ", ")
				differing++
			case complete:
				line.status = fixCheckIdentical
				line.file = fmt.Sprintf("%d files", len(vendorFiles))
				compared++
			default:
				line.status = fixCheckUnknown
				line.file = "unreadable file"
				unreadable++
			}
		case vendorOK:
			line.status = fixCheckUnknown
			line.file = fmt.Sprintf("missing from the published release; %d files in vendor", len(vendorFiles))
			unavailable++
		case releaseOK:
			line.status = fixCheckUnknown
			line.file = fmt.Sprintf("missing from vendor; %d files in the published release", len(releaseFiles))
			unavailable++
		default:
			line.status = fixCheckUnknown
			line.file = "missing from vendor and the published release"
			unavailable++
		}
		res.symbols = append(res.symbols, line)
	}
	switch {
	case differing > 0:
		res.status = fixCheckDiffers
	case compared > 0 && unavailable == 0 && unreadable == 0:
		res.status = fixCheckIdentical
	default:
		switch {
		case unavailable > 0:
			res.note = fmt.Sprintf("%d of %d packages could not be compared", unavailable, len(packages))
		case unreadable > 0:
			res.note = fmt.Sprintf("%d of %d packages could not be read", unreadable, len(packages))
		default:
			res.note = fmt.Sprintf("no advisory package of %s was compared", module)
		}
	}
	return res, nil
}

// releaseCheckPackages names every module-relative package directory the
// advisory attributes to module: the explicit import paths of an entry, else
// its named package. Unlike the fixed-release check there is no symbol cap or
// declaration fallback: a release comparison must cover the whole advisory
// package set.
func releaseCheckPackages(adv *Advisory, graph *ModuleGraph, module string) []string {
	if adv == nil {
		return nil
	}
	var pkgs []string
	for _, p := range adv.GoPackages() {
		if !affectedPackageProvidedBy(p, graph, module) {
			continue
		}
		if len(p.ImportPaths) == 0 {
			pkgs = append(pkgs, strings.TrimSpace(p.Package))
			continue
		}
		for _, ip := range p.ImportPaths {
			pkgs = append(pkgs, strings.TrimSpace(ip))
		}
	}
	return fixCheckRelPaths(module, pkgs)
}

// fixCheckPackages lists the module-relative directories to compare: the
// advisory import paths the module provides; when it lists none, the packages
// that declare the advisory symbols in the installed source.
func fixCheckPackages(ctx context.Context, adv *Advisory, graph *ModuleGraph, module, installedDir string) []string {
	if adv == nil {
		return nil
	}
	var pkgs []string
	for _, p := range adv.GoPackages() {
		if !affectedPackageProvidedBy(p, graph, module) {
			continue
		}
		for _, ip := range p.ImportPaths {
			pkgs = append(pkgs, strings.TrimSpace(ip))
		}
	}
	if len(fixCheckRelPaths(module, pkgs)) == 0 {
		pkgs = nil
		for _, p := range adv.GoPackages() {
			if !affectedPackageProvidedBy(p, graph, module) {
				continue
			}
			for _, raw := range p.Symbols {
				if _, file, found, err := findModuleDeclaration(ctx, installedDir, newFixCheckSymbol(strings.TrimSpace(raw))); err == nil && found {
					pkgs = append(pkgs, strings.TrimSpace(filepath.ToSlash(filepath.Join(module, filepath.Dir(file)))))
				}
				if len(pkgs) == fixCheckMaxSymbols {
					break
				}
			}
		}
	}
	return fixCheckRelPaths(module, pkgs)
}

// fixCheckRelPaths turns package paths into module-relative directories, the
// module root included ("."); paths outside the module, duplicates and blanks
// are dropped and the order is stable.
func fixCheckRelPaths(module string, pkgs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range pkgs {
		p = strings.TrimSpace(p)
		if p == "" || (p != module && !strings.HasPrefix(p, module+"/")) {
			continue
		}
		rel := "."
		if p != module {
			rel = strings.TrimPrefix(p, module+"/")
			// The advisory text is external input: a path segment that
			// escapes the module or names no package is not a package.
			if !validModulePath(rel) {
				continue
			}
		}
		if seen[rel] {
			continue
		}
		seen[rel] = true
		out = append(out, rel)
	}
	sort.Strings(out)
	return out
}

// fixCheckDisplay names a module-relative package directory the way a reader
// expects: the module path itself for the root.
func fixCheckDisplay(module, rel string) string {
	if rel == "." {
		return module
	}
	return module + "/" + rel
}

// fixCheckPackageFiles lists the non-test Go files directly inside a package
// directory of a module source; ok is false when the directory is absent or
// holds no Go file. Sub-directories are other packages and are not included.
func fixCheckPackageFiles(moduleDir, rel string) ([]string, bool) {
	entries, err := os.ReadDir(filepath.Join(moduleDir, filepath.FromSlash(rel)))
	if err != nil {
		return nil, false
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files = append(files, name)
	}
	sort.Strings(files)
	return files, len(files) > 0
}

// fixCheckPackageDiff returns the file names that differ between the installed
// package directory and a comparison directory (the fixed release, or the
// published release at the installed version): changed content, or present on
// one side only, at most four. complete is false when a file could not be
// read, so an empty result is byte-identical only when complete.
func fixCheckPackageDiff(installedDir, comparisonDir, rel string, installedFiles, comparisonFiles []string) (changed []string, complete bool) {
	in := func(list []string, name string) bool {
		for _, n := range list {
			if n == name {
				return true
			}
		}
		return false
	}
	complete = true
	note := func(name string) {
		if len(changed) < 4 {
			changed = append(changed, name)
		}
	}
	for _, name := range installedFiles {
		if !in(comparisonFiles, name) {
			note(name + " (missing in comparison)")
			continue
		}
		a, errA := os.ReadFile(filepath.Join(installedDir, filepath.FromSlash(rel), name))
		b, errB := os.ReadFile(filepath.Join(comparisonDir, filepath.FromSlash(rel), name))
		if errA != nil || errB != nil {
			complete = false
			continue
		}
		if !bytes.Equal(a, b) {
			note(name)
		}
	}
	for _, name := range comparisonFiles {
		if !in(installedFiles, name) {
			note(name + " (missing in installed)")
		}
	}
	return changed, complete
}

// fixCheckInstalledSource resolves the installed source: the materialized or
// vendored module first, then the snapshot's vendor tree.
func fixCheckInstalledSource(env Env, graph *ModuleGraph, module string) (dir, version string, ok bool) {
	version = fixCheckGraphVersion(graph, module)
	if env.Sources != nil {
		if d, v, found := env.Sources.Resolve(module); found {
			if v == "" {
				v = version
			}
			return d, v, true
		}
		if version == "" {
			version = strings.TrimSpace(env.Sources.Versions[module])
		}
	}
	if env.Repo != "" {
		if d := filepath.Join(env.Repo, "vendor", filepath.FromSlash(module)); isSourceDir(d) {
			return d, version, true
		}
	}
	return "", version, false
}

func fixCheckGraphVersion(graph *ModuleGraph, module string) string {
	if graph == nil {
		return ""
	}
	if m, ok := graph.Lookup(module); ok {
		return strings.TrimSpace(m.Version)
	}
	return ""
}

// fixCheckFixedSource returns the materialized fixed release, and its version
// even when the source itself is unavailable.
func fixCheckFixedSource(env Env, module string) (dir, version string, ok bool) {
	if env.Sources == nil {
		return "", "", false
	}
	version = strings.TrimSpace(env.Sources.FixedVersions[module])
	if d, v, found := env.Sources.FixedDir(module); found {
		return d, v, true
	}
	return "", version, false
}

// findModuleDeclaration locates one symbol's declaration under a module source
// root and returns its declaration text and module-relative file. A
// type-qualified symbol is matched as a method on the receiver base type
// first; when that fails the bare name is accepted, because an advisory may
// spell a package-level function pkg.Func the same way.
func findModuleDeclaration(ctx context.Context, dir string, sym fixCheckSymbol) (text, file string, found bool, err error) {
	if dir == "" {
		return "", "", false, nil
	}
	var files []string
	seen := 0
	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if path == dir {
			return nil
		}
		if seen%scanCtxCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		seen++
		if d.Type()&fs.ModeSymlink != 0 || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if walkErr != nil {
		if err := ctx.Err(); err != nil {
			return "", "", false, err
		}
		return "", "", false, fmt.Errorf("fixcheck %s: %w", dir, walkErr)
	}
	sort.Strings(files)
	for pass := range 2 {
		if pass == 1 && sym.recv == "" {
			break
		}
		strict := pass == 0 && sym.recv != ""
		for _, path := range files {
			if err := ctx.Err(); err != nil {
				return "", "", false, err
			}
			info, statErr := os.Stat(path)
			if statErr != nil || !info.Mode().IsRegular() || info.Size() > scanMaxFileBytes {
				continue
			}
			src, readErr := os.ReadFile(path)
			if readErr != nil {
				continue
			}
			fset := token.NewFileSet()
			f, parseErr := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
			if parseErr != nil || f == nil {
				continue
			}
			if body, ok := findFixCheckDeclaration(src, fset, f, sym, strict); ok {
				rel, relErr := filepath.Rel(dir, path)
				if relErr != nil {
					rel = filepath.Base(path)
				}
				return body, filepath.ToSlash(rel), true, nil
			}
		}
	}
	return "", "", false, nil
}

// findFixCheckDeclaration extracts the declaration text of one symbol from a
// parsed file. A method matches only on the receiver base type in strict mode;
// a bare function, type, var or const matches by name.
func findFixCheckDeclaration(src []byte, fset *token.FileSet, f *ast.File, sym fixCheckSymbol, strict bool) (string, bool) {
	textOf := func(n ast.Node) string {
		start := fset.Position(n.Pos()).Offset
		end := fset.Position(n.End()).Offset
		if start < 0 || end <= start || end > len(src) {
			return ""
		}
		return string(src[start:end])
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name == nil || d.Name.Name != sym.name {
				continue
			}
			if strict {
				if d.Recv == nil || len(d.Recv.List) == 0 || receiverBase(d.Recv.List[0].Type) != sym.recv {
					continue
				}
			}
			if body := textOf(d); body != "" {
				return body, true
			}
		case *ast.GenDecl:
			if strict {
				continue
			}
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name != nil && s.Name.Name == sym.name {
						if body := textOf(s); body != "" {
							return body, true
						}
					}
				case *ast.ValueSpec:
					for _, n := range s.Names {
						if n != nil && n.Name == sym.name {
							if body := textOf(s); body != "" {
								return body, true
							}
						}
					}
				}
			}
		}
	}
	return "", false
}

func executeFetch(ctx context.Context, env Env, args map[string]any) (string, error) {
	rawURL, ok := obsArgString(args, "url")
	if !ok || rawURL == "" {
		return "", fmt.Errorf("fetch: url is required")
	}
	allowed := 0
	permitted := false
	if env.Advisory != nil {
		urls := env.Advisory.ReferenceURLs()
		allowed = len(urls)
		for _, u := range urls {
			if u == rawURL {
				permitted = true
				break
			}
		}
	}
	if !permitted {
		return "", fmt.Errorf("fetch: url %q is not an advisory reference (allowed %d)", rawURL, allowed)
	}

	var cachePath string
	if env.CacheDir != "" {
		cachePath = filepath.Join(env.CacheDir, "fetch", fetchCacheName(rawURL)+".txt")
	}
	var body []byte
	cached := false
	if cachePath != "" {
		b, err := os.ReadFile(cachePath)
		if err == nil {
			body = b
			cached = true
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("fetch: read cache: %w", err)
		}
	}
	if !cached {
		body = nil
		var err error
		body, err = fetchURLBody(ctx, rawURL)
		if err != nil {
			return "", err
		}
		if cachePath != "" {
			if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
				return "", fmt.Errorf("fetch: create cache dir: %w", err)
			}
			if err := os.WriteFile(cachePath, body, 0o644); err != nil {
				return "", fmt.Errorf("fetch: write cache: %w", err)
			}
		}
	}
	body = obsTruncateBytes(body, fetchMaxBytes)
	sum := sha256.Sum256(body)
	var b strings.Builder
	fmt.Fprintf(&b, "fetch %s bytes=%d sha256=%x", rawURL, len(body), sum)
	if len(body) > 0 {
		b.WriteByte('\n')
		b.Write(body)
	}
	return b.String(), nil
}

func fetchURLBody(ctx context.Context, rawURL string) ([]byte, error) {
	client := FetchClient
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch: build request for %s: %w", rawURL, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch: GET %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		status := resp.Status
		if status == "" {
			status = fmt.Sprintf("%d", resp.StatusCode)
		}
		return nil, fmt.Errorf("fetch: GET %s: %s", rawURL, status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, fetchMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("fetch: read %s: %w", rawURL, err)
	}
	if len(raw) > fetchMaxBytes {
		raw = raw[:fetchMaxBytes]
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(contentType, "text/html") {
		raw = stripHTMLText(raw)
	}
	return obsTruncateBytes(raw, fetchMaxBytes), nil
}

func stripHTMLText(b []byte) []byte {
	s := string(b)
	s = htmlScriptRE.ReplaceAllString(s, " ")
	s = htmlStyleRE.ReplaceAllString(s, " ")
	s = htmlTagRE.ReplaceAllString(s, " ")
	return []byte(html.UnescapeString(s))
}

func fetchCacheName(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(sum[:])[:16]
}

func validateSearchSubject(subject string) error {
	if subject == "" {
		return fmt.Errorf("search: subject is required")
	}
	if strings.ContainsAny(subject, "\r\n") {
		return fmt.Errorf("search: subject must be a single line")
	}
	if utf8.RuneCountInString(subject) > searchMaxSubject {
		return fmt.Errorf("search: subject exceeds %d characters", searchMaxSubject)
	}
	return nil
}

func validateSymbolSubject(subject string) error {
	if strings.TrimSpace(subject) == "" {
		return fmt.Errorf("symbols: subject is required")
	}
	if strings.ContainsAny(subject, "\r\n") {
		return fmt.Errorf("symbols: subject must be a single line")
	}
	return nil
}

func sortHits(hits []Hit) {
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Path != hits[j].Path {
			return hits[i].Path < hits[j].Path
		}
		return hits[i].Line < hits[j].Line
	})
}

// snapshotPath validates a model-supplied relative path against the snapshot.
// The snapshot root is resolved once per call so a symlinked repository path
// still walks and still bounds the file.
func snapshotPath(repo, raw string) (string, string, error) {
	if strings.TrimSpace(repo) == "" {
		return "", "", fmt.Errorf("root path is empty")
	}
	root := repo
	if resolved, err := filepath.EvalSymlinks(repo); err == nil {
		root = resolved
	}
	return containedPath(root, raw)
}

// containedPath validates a model-supplied relative path against an already
// resolved root and returns both its cleaned form (header spelling) and its
// filesystem location. Absolute paths, any ".." segment and symlinks
// resolving outside the root are rejected.
func containedPath(root, raw string) (string, string, error) {
	if strings.TrimSpace(root) == "" {
		return "", "", fmt.Errorf("root path is empty")
	}
	if raw == "" {
		return "", "", fmt.Errorf("path is empty")
	}
	slashed := strings.ReplaceAll(raw, "\\", "/")
	if strings.HasPrefix(slashed, "/") || filepath.IsAbs(raw) {
		return "", "", fmt.Errorf("path %q is absolute", raw)
	}
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return "", "", fmt.Errorf("path %q contains ..", raw)
		}
	}
	clean := filepath.Clean(filepath.FromSlash(slashed))
	if clean == "." || clean == "" || clean == string(filepath.Separator) {
		return "", "", fmt.Errorf("path %q is not a file", raw)
	}
	full := filepath.Join(root, clean)
	if resolved, err := filepath.EvalSymlinks(full); err == nil {
		rel, err := filepath.Rel(root, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", "", fmt.Errorf("path %q resolves outside the snapshot", raw)
		}
	}
	return clean, full, nil
}

func obsArgString(args map[string]any, key string) (string, bool) {
	if args == nil {
		return "", false
	}
	v, ok := args[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func obsArgInt(args map[string]any, key string) (int, bool) {
	if args == nil {
		return 0, false
	}
	v, ok := args[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int8:
		return int(n), true
	case int16:
		return int(n), true
	case int32:
		return int(n), true
	case int64:
		return int(n), true
	case float32:
		f := float64(n)
		if f != math.Trunc(f) {
			return 0, false
		}
		return int(f), true
	case float64:
		if n != math.Trunc(n) {
			return 0, false
		}
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return int(i), true
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil {
			return 0, false
		}
		return i, true
	}
	return 0, false
}

func obsHashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func obsTruncateBytes(b []byte, max int) []byte {
	if len(b) <= max {
		return b
	}
	return b[:max]
}

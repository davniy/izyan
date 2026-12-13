package main

import (
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

type mapping struct {
	Fields     map[string]string
	Components map[string]struct {
		Repo, Default string
		Refs          map[string]string
		Overrides     map[string]any `json:"eval_overrides"`
	}
	Skip    []string `json:"skip_packages"`
	Version string   `json:"product_version_field"`
	Pattern string   `json:"product_version_regex"`
}
type record struct {
	Unit       map[string]any
	Attributes []struct {
		Attribute struct{ Code string }
		Value     any
	}
}

func text(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case map[string]any:
		return cmp.Or(text(x["name"]), text(x["code"]), "?")
	case []any:
		parts := make([]string, len(x))
		for i, item := range x {
			parts[i] = text(item)
		}
		return strings.Join(parts, ",")
	default:
		return fmt.Sprint(v)
	}
}

func priority(id string) int {
	for i, prefix := range []string{"GHSA", "GO-", "CVE"} {
		if strings.HasPrefix(id, prefix) {
			return i
		}
	}
	return 3
}

var publicID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func advisory(dir, ids string, client *http.Client) (string, error) {
	candidates := strings.Split(ids, ",")
	for i, id := range candidates {
		candidates[i] = strings.TrimSpace(id)
	}
	slices.SortFunc(candidates, func(a, b string) int { return cmp.Or(cmp.Compare(priority(a), priority(b)), cmp.Compare(a, b)) })
	for _, id := range candidates {
		if !publicID.MatchString(id) {
			continue
		}
		path := filepath.Join(dir, id+".json")
		data, err := os.ReadFile(path)
		if err == nil && json.Valid(data) {
			return id, nil
		}
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		if client == nil {
			continue
		}
		resp, err := client.Get("https://api.osv.dev/v1/vulns/" + id)
		if err != nil {
			continue
		}
		data, err = io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || !json.Valid(data) {
			continue
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			return "", err
		}
		return id, nil
	}
	return "", nil
}

func load(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}
func generate(config, export, root, out string, client *http.Client) error {
	var cfg mapping
	var records []record
	if err := load(config, &cfg); err != nil {
		return err
	}
	if err := load(export, &records); err != nil {
		return err
	}
	for _, f := range []string{"component", "package", "package_version", "vuln_ids", "rationale"} {
		if cfg.Fields[f] == "" {
			return fmt.Errorf("missing field mapping for %s", f)
		}
	}
	pattern, err := regexp.Compile(cmp.Or(cfg.Pattern, `(\d+\.[\d.]+(?:-[a-zA-Z0-9.]+)?)\s*$`))
	if err != nil || pattern.NumSubexp() < 1 {
		return fmt.Errorf("require version pattern with a capture group")
	}
	dir := filepath.Join(root, "advisories", "reviewed")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	cases := []map[string]any{}
	skipped := 0
	for _, item := range records {
		attrs := map[string]string{}
		for _, a := range item.Attributes {
			attrs[a.Attribute.Code] = text(a.Value)
		}
		get := func(key string) string { return attrs[cfg.Fields[key]] }
		name, pkg := get("component"), get("package")
		comp, ok := cfg.Components[name]
		if !ok || slices.Contains(cfg.Skip, pkg) {
			continue
		}
		version := "?"
		if m := pattern.FindStringSubmatch(text(item.Unit[cmp.Or(cfg.Version, "summary")])); m != nil {
			version = m[1]
		}
		ref := cmp.Or(comp.Refs[version], comp.Default)
		if ref == "" {
			skipped++
			continue
		}
		code := text(item.Unit["code"])
		if code == "" || comp.Repo == "" {
			return fmt.Errorf("missing item code or mapped repository")
		}
		id, err := advisory(dir, get("vuln_ids"), client)
		if err != nil {
			return err
		}
		if id == "" {
			skipped++
			continue
		}
		c := map[string]any{
			"id":   "rev-" + code[strings.LastIndex(code, "-")+1:],
			"vuln": id, "vuln_file": "advisories/reviewed/" + id + ".json", "repo": comp.Repo, "ref": ref,
			"expect": []string{"NOT_AFFECTED", "NO_EXPLOIT_PATH_FOUND", "INCONCLUSIVE"},
			"_note":  fmt.Sprintf("%s | %s %s | pkg %s %s | human: %.300s", code, name, version, pkg, get("package_version"), strings.TrimSpace(get("rationale"))),
		}
		maps.Copy(c, comp.Overrides)
		cases = append(cases, c)
	}
	data, err := json.MarshalIndent(map[string]any{"cases": cases}, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(out, data, 0600); err != nil {
		return err
	}
	fmt.Printf("cases=%d skipped=%d\n", len(cases), skipped)
	return nil
}

func main() {
	out := flag.String("out", "eval/corpus-reviewed.json", "private output file")
	offline := flag.Bool("offline", false, "use only cached public advisories")
	flag.Parse()
	var client *http.Client
	if !*offline {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	if err := generate(os.Getenv("REVIEWED_MAP"), os.Getenv("REVIEWED_RAW"), "eval", *out, client); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

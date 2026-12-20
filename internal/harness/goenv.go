package harness

import (
	"os"
	"regexp"
	"strings"
)

// goBuildEnvKeys are the Go build/proxy variables that --go-env applies to
// child Go processes (`go list`, `govulncheck`, `go mod download`).
var goBuildEnvKeys = map[string]struct{}{
	"GOPROXY":     {},
	"GOSUMDB":     {},
	"GONOPROXY":   {},
	"GONOSUMDB":   {},
	"GOPRIVATE":   {},
	"HTTP_PROXY":  {},
	"HTTPS_PROXY": {},
	"NO_PROXY":    {},
	"http_proxy":  {},
	"https_proxy": {},
	"no_proxy":    {},
}

var (
	// urlCredentialsPattern matches scheme://user:password@host in URLs
	// echoed by `go` or `govulncheck` errors (e.g. authenticated GOPROXY).
	urlCredentialsPattern = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^/?#@\s:]+):([^/?#@\s]+)@`)
	// jwtTokenPattern matches JSON Web Tokens that may appear in malformed
	// GOPROXY URLs or auth error logs.
	jwtTokenPattern = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
)

// LoadGoEnv reads Go build/proxy variables from a dotenv file and overrides
// those keys in the current process environment. Non-Go keys (e.g. LLM_*) are
// ignored so the same dotenv file may carry both LLM and Go proxy settings.
// An empty path is a no-op.
func LoadGoEnv(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	entries, err := parseDotEnvFile(path)
	if err != nil {
		return err
	}
	for _, kv := range entries {
		if _, ok := goBuildEnvKeys[kv[0]]; !ok {
			continue
		}
		if err := os.Setenv(kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

// LoadRunEnv loads variables from llmEnv (without overriding ambient env),
// then applies Go build/proxy overrides from goEnv when explicitly provided.
// An explicit goEnv file always wins for Go build/proxy keys, whereas llmEnv
// alone never clobbers ambient HTTP_PROXY/HTTPS_PROXY/NO_PROXY settings.
func LoadRunEnv(llmEnv, goEnv string) error {
	llmEnv = strings.TrimSpace(llmEnv)
	goEnv = strings.TrimSpace(goEnv)
	if llmEnv != "" {
		if err := LoadDotEnv(llmEnv); err != nil {
			return err
		}
	}
	if goEnv == "" {
		return nil
	}
	return LoadGoEnv(goEnv)
}

// RedactURLCredentials scrubs JWTs and scheme://user:pass@ credentials from
// tool diagnostics (such as `go` or `govulncheck` errors echoing GOPROXY).
func RedactURLCredentials(s string) string {
	s = jwtTokenPattern.ReplaceAllString(s, "[REDACTED_JWT]")
	return urlCredentialsPattern.ReplaceAllString(s, "${1}${2}:[REDACTED]@")
}

func parseDotEnvFile(path string) ([][2]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		out = append(out, [2]string{k, v})
	}
	return out, nil
}

package harness

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	defaultReadLimit = 150
	maxReadLimit     = 250
	maxReadBytes     = 32 << 10
	maxListFiles     = 200
	maxGrepMatches   = 40
	maxGrepBytes     = 16 << 10
	maxGrepFileBytes = 2 << 20
	maxLineChars     = 400
)

var (
	skipDirs = map[string]bool{
		".git":         true,
		"vendor":       true,
		"node_modules": true,
		".idea":        true,
		".vscode":      true,
	}

	skipGrepFiles = map[string]bool{
		"go.sum":   true,
		".gen-sig": true,
	}

	skipListFiles = map[string]bool{
		".gen-sig": true,
	}

	// Secret redaction patterns applied before returning file contents to the LLM.
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)`),
		regexp.MustCompile(`(?i)\b(bearer\s+[A-Za-z0-9._\-]{16,})`),
		regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,})\b`),
		regexp.MustCompile(`(?i)((?:api[_-]?key|secret|password|passwd|token|auth[_-]?token)\s*[:=]\s*["'])([^"'\n]{8,})(["'])`),
		regexp.MustCompile(`(https?://[^/\s:@]+:)([^/\s@]+)(@)`),
	}
)

// RedactSecrets masks credentials, JWTs, URL userinfo, and private keys in text before sending to an LLM.
func RedactSecrets(text string) string {
	out := secretPatterns[0].ReplaceAllString(text, "[REDACTED_PRIVATE_KEY]")
	out = secretPatterns[1].ReplaceAllString(out, "Bearer [REDACTED]")
	out = secretPatterns[2].ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = secretPatterns[3].ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = secretPatterns[4].ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = RedactURLCredentials(out)
	return out
}

// ToolBox executes the 3 universal read-only coding-agent tools against repoDir.
type ToolBox struct {
	repoRoot string
}

// NewToolBox validates and resolves repoDir.
func NewToolBox(repoDir string) (*ToolBox, error) {
	abs, err := filepath.Abs(strings.TrimSpace(repoDir))
	if err != nil {
		return nil, fmt.Errorf("harness: resolve repo dir: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("harness: repo dir %s: %w", abs, err)
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("harness: repo dir %s is not a directory", resolved)
	}
	return &ToolBox{repoRoot: resolved}, nil
}

// ToolDefinitions returns the OpenAI function schemas for the 4 harness tools.
func ToolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Type: "function",
			Function: FunctionSpec{
				Name:        "list_files",
				Description: "List files in the repository (excludes .git and vendor). Use to understand project layout and find entrypoints or config files.",
				Parameters: json.RawMessage(`{
					"type": "object",
					"properties": {
						"path": {"type": "string", "description": "Optional relative subdirectory to list (default: repository root)"},
						"pattern": {"type": "string", "description": "Optional filename glob pattern, e.g. '*.go' or '*server*'"}
					},
					"additionalProperties": false
				}`),
			},
		},
		{
			Type: "function",
			Function: FunctionSpec{
				Name:        "grep",
				Description: "Search repository files with a Go regular expression (excludes .git and vendor). Returns file:line matches with optional context lines.",
				Parameters: json.RawMessage(`{
					"type": "object",
					"properties": {
						"pattern": {"type": "string", "description": "Regular expression pattern to search for"},
						"path": {"type": "string", "description": "Optional relative file or subdirectory to restrict the search"},
						"context_lines": {"type": "integer", "description": "Optional number of context lines before and after each match (0-3)"}
					},
					"required": ["pattern"],
					"additionalProperties": false
				}`),
			},
		},
		{
			Type: "function",
			Function: FunctionSpec{
				Name:        "read_file",
				Description: "Read numbered lines from a repository file. Always call this to inspect call sites and surrounding logic before concluding.",
				Parameters: json.RawMessage(`{
					"type": "object",
					"properties": {
						"path": {"type": "string", "description": "Repository-relative file path"},
						"start_line": {"type": "integer", "description": "1-based start line number (default: 1)"},
						"limit": {"type": "integer", "description": "Number of lines to read (default: 150, max: 250)"}
					},
					"required": ["path"],
					"additionalProperties": false
				}`),
			},
		},
		{
			Type: "function",
			Function: FunctionSpec{
				Name:        "submit_analysis",
				Description: "Submit your final structured vulnerability analysis once all relevant code has been inspected. Every citation must reference an ev_id returned by a previous tool call and contain a verbatim quote (>= 6 chars) from its output.",
				Parameters: json.RawMessage(`{
					"type": "object",
					"properties": {
						"assessment": {
							"type": "string",
							"enum": ["exploitable", "not_exploitable", "needs_env_confirmation", "uncertain"],
							"description": "Your code-level assessment of this vulnerability in this product"
						},
						"summary": {
							"type": "string",
							"description": "Concise 1-3 sentence technical justification grounded in the code read"
						},
						"entrypoint": {
							"type": "string",
							"description": "Product entrypoint reaching the vulnerable operation (e.g. HTTP handler, CLI main, gRPC server, or 'none')"
						},
						"input_origin": {
							"type": "string",
							"enum": ["untrusted_network", "untrusted_input", "constant", "config_or_env", "internal", "unknown"],
							"description": "Where the input reaching the vulnerable operation comes from"
						},
						"mitigation_or_gate": {
							"type": "string",
							"description": "Observed barrier, sanitizer, validation, disabled feature, or 'none'"
						},
						"external_question": {
							"type": "string",
							"description": "Required when assessment is needs_env_confirmation: one concrete yes/no question for the operator/developer about deployment, config, or trust boundary"
						},
						"precondition_api": {
							"type": "string",
							"description": "Optional (for not_exploitable only): exact Go package path or exported package-level function/constructor (e.g. 'google.golang.org/grpc/xds.NewGRPCServer' or 'xds.NewGRPCServer') that the advisory explicitly states is required to trigger the vulnerability and is NOT used in this product. Do NOT nominate methods on types."
						},
						"precondition_advisory_quote": {
							"type": "string",
							"description": "Optional (required if precondition_api is set): exact verbatim sentence or phrase copied from <advisory> stating that precondition_api is required to trigger the vulnerability"
						},
						"citations": {
							"type": "array",
							"items": {
								"type": "object",
								"properties": {
									"ev_id": {"type": "string", "description": "Evidence ID from a previous tool response, e.g. ev-1"},
									"file": {"type": "string", "description": "Repository-relative file path"},
									"line": {"type": "integer", "description": "1-based line number"},
									"quote": {"type": "string", "description": "Verbatim code fragment (>= 6 chars) appearing in ev_id output"}
								},
								"required": ["ev_id", "quote"],
								"additionalProperties": false
							}
						}
					},
					"required": ["assessment", "summary", "entrypoint", "input_origin", "mitigation_or_gate", "citations"],
					"additionalProperties": false
				}`),
			},
		},
	}
}

// Execute runs one read-only tool and returns an Observation (not yet assigned an ev_id).
func (tb *ToolBox) Execute(ctx context.Context, name, rawArgs string) Observation {
	obs := Observation{Tool: name, Args: rawArgs}
	var err error
	switch name {
	case "list_files":
		var args struct {
			Path    string `json:"path"`
			Pattern string `json:"pattern"`
		}
		if err = json.Unmarshal([]byte(rawArgs), &args); err == nil {
			obs.RawOutput, obs.Truncated, err = tb.listFiles(ctx, args.Path, args.Pattern)
		}
	case "grep":
		var args struct {
			Pattern      string `json:"pattern"`
			Path         string `json:"path"`
			ContextLines int    `json:"context_lines"`
		}
		if err = json.Unmarshal([]byte(rawArgs), &args); err == nil {
			obs.RawOutput, obs.Truncated, err = tb.grep(ctx, args.Pattern, args.Path, args.ContextLines)
		}
	case "read_file":
		var args struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
			Limit     int    `json:"limit"`
		}
		if err = json.Unmarshal([]byte(rawArgs), &args); err == nil {
			obs.RawOutput, obs.ReadRange, obs.Truncated, err = tb.readFile(ctx, args.Path, args.StartLine, args.Limit)
		}
	default:
		err = fmt.Errorf("unknown tool %q", name)
	}
	if err != nil {
		obs.Tainted = true
		obs.Error = err.Error()
		obs.RawOutput = "error: " + err.Error()
		return obs
	}
	// Truncation (e.g. grep hitting maxGrepMatches or read_file hitting maxReadBytes)
	// is recorded in obs.Truncated without tainting valid verbatim output already read.
	obs.RawOutput = RedactSecrets(obs.RawOutput)
	return obs
}

func (tb *ToolBox) resolveContained(rel string) (cleanRel, fullPath string, err error) {
	rel = strings.TrimSpace(rel)
	if rel == "" || rel == "." {
		return ".", tb.repoRoot, nil
	}
	if filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("path %q must be repository-relative", rel)
	}
	cleaned := filepath.Clean(rel)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("path %q escapes repository root", rel)
	}
	candidate := filepath.Join(tb.repoRoot, cleaned)
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", "", err
	}
	if resolved != tb.repoRoot && !strings.HasPrefix(resolved, tb.repoRoot+string(filepath.Separator)) {
		return "", "", fmt.Errorf("path %q resolves outside repository root", rel)
	}
	return filepath.ToSlash(cleaned), resolved, nil
}

func (tb *ToolBox) listFiles(ctx context.Context, subPath, pattern string) (string, bool, error) {
	_, startDir, err := tb.resolveContained(subPath)
	if err != nil {
		return "", false, err
	}
	var files []string
	truncated := false
	err = filepath.WalkDir(startDir, func(p string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if p != startDir && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if skipListFiles[d.Name()] {
			return nil
		}
		if pattern != "" {
			matched, mErr := filepath.Match(pattern, d.Name())
			if mErr != nil {
				return fmt.Errorf("invalid glob pattern %q: %w", pattern, mErr)
			}
			if !matched {
				return nil
			}
		}
		rel, rErr := filepath.Rel(tb.repoRoot, p)
		if rErr != nil {
			return nil
		}
		files = append(files, filepath.ToSlash(rel))
		if len(files) >= maxListFiles {
			truncated = true
			return fs.SkipAll
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return "", false, err
	}
	sort.Strings(files)
	var b strings.Builder
	fmt.Fprintf(&b, "files=%d", len(files))
	if truncated {
		b.WriteString(" (truncated)")
	}
	for _, f := range files {
		b.WriteByte('\n')
		b.WriteString(f)
	}
	return b.String(), truncated, nil
}

func (tb *ToolBox) grep(ctx context.Context, pattern, subPath string, contextLines int) (string, bool, error) {
	if strings.TrimSpace(pattern) == "" {
		return "", false, errors.New("grep: pattern is required")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", false, fmt.Errorf("grep: invalid regex: %w", err)
	}
	if contextLines < 0 {
		contextLines = 0
	}
	if contextLines > 3 {
		contextLines = 3
	}
	_, startPath, err := tb.resolveContained(subPath)
	if err != nil {
		return "", false, err
	}

	var files []string
	st, err := os.Stat(startPath)
	if err != nil {
		return "", false, err
	}
	if !st.IsDir() {
		files = []string{startPath}
	} else {
		_ = filepath.WalkDir(startPath, func(p string, d fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				if p != startPath && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if skipGrepFiles[d.Name()] {
				return nil
			}
			files = append(files, p)
			return nil
		})
		sort.Strings(files)
	}

	var b strings.Builder
	matches := 0
	truncated := false
	for _, f := range files {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		info, err := os.Stat(f)
		if err != nil || info.Size() > maxGrepFileBytes {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil || !utf8.Valid(raw) {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		rel, _ := filepath.Rel(tb.repoRoot, f)
		relSlash := filepath.ToSlash(rel)
		for idx, line := range lines {
			if !re.MatchString(line) {
				continue
			}
			matches++
			if matches > maxGrepMatches {
				truncated = true
				break
			}
			lo := max(0, idx-contextLines)
			hi := min(len(lines)-1, idx+contextLines)
			for j := lo; j <= hi; j++ {
				sep := ":"
				if j != idx {
					sep = "-"
				}
				fmt.Fprintf(&b, "%s:%d%s %s\n", relSlash, j+1, sep, clipLine(strings.TrimSuffix(lines[j], "\r")))
			}
			if b.Len() >= maxGrepBytes {
				truncated = true
				break
			}
		}
		if truncated {
			break
		}
	}
	header := fmt.Sprintf("grep %q matches=%d", pattern, min(matches, maxGrepMatches))
	if truncated {
		header += " (truncated)"
	}
	if b.Len() == 0 {
		return header, false, nil
	}
	return header + "\n" + strings.TrimSuffix(b.String(), "\n"), truncated, nil
}

func (tb *ToolBox) readFile(ctx context.Context, relPath string, startLine, limit int) (string, *ReadRange, bool, error) {
	if strings.TrimSpace(relPath) == "" {
		return "", nil, false, errors.New("read_file: path is required")
	}
	cleanRel, fullPath, err := tb.resolveContained(relPath)
	if err != nil {
		return "", nil, false, err
	}
	if startLine < 1 {
		startLine = 1
	}
	if limit <= 0 {
		limit = defaultReadLimit
	}
	if limit > maxReadLimit {
		limit = maxReadLimit
	}
	endLine := startLine + limit - 1

	f, err := os.Open(fullPath)
	if err != nil {
		return "", nil, false, err
	}
	defer func() { _ = f.Close() }()

	var b strings.Builder
	reader := bufio.NewReaderSize(f, 32*1024)
	lineNo := 0
	actualEnd := startLine - 1
	totalBytes := 0
	truncated := false
	for {
		if ctx.Err() != nil {
			return "", nil, false, ctx.Err()
		}
		line, rErr := reader.ReadString('\n')
		if len(line) > 0 {
			lineNo++
			if lineNo >= startLine && lineNo <= endLine {
				trimmed := strings.TrimRight(line, "\r\n")
				clipped := clipLine(trimmed)
				if totalBytes+len(clipped) > maxReadBytes {
					truncated = true
					break
				}
				totalBytes += len(clipped)
				fmt.Fprintf(&b, "\n%d: %s", lineNo, clipped)
				actualEnd = lineNo
			}
			if lineNo >= endLine {
				break
			}
		}
		if rErr != nil {
			break
		}
	}
	if actualEnd < startLine {
		return fmt.Sprintf("read_file %s:%d-%d (empty/past EOF, total_lines=%d)", cleanRel, startLine, endLine, lineNo), nil, false, nil
	}
	header := fmt.Sprintf("read_file %s:%d-%d", cleanRel, startLine, actualEnd)
	if truncated {
		header += " (truncated)"
	}
	return header + b.String(), &ReadRange{File: cleanRel, StartLine: startLine, EndLine: actualEnd}, truncated, nil
}

func clipLine(s string) string {
	if len(s) <= maxLineChars {
		return s
	}
	// Preserve UTF-8 rune boundary.
	cut := maxLineChars
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

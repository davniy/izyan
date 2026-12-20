package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	// InputSchemaVersion identifies serialized Step 1 input.json artifacts.
	InputSchemaVersion = "triage-input/v1"

	// DefaultRepoContextFile is the repository-relative path auto-discovered
	// for structured product/deployment context when present.
	DefaultRepoContextFile = ".izyan/context.json"

	maxContextNoteBytes  = 2000
	maxExternalCmdOutput = 256 * 1024
)

// DeploymentContext holds structured product/deployment metadata provided by
// the operator, CI, or repository `.izyan/context.json` file.
// It helps both deterministic OS scoping (TargetOS) and Step 3/Step 5
// reasoning about exposure, auth, and enabled features without ever letting
// the LLM emit OpenVEX `not_affected` alone.
type DeploymentContext struct {
	TargetOS         string   `json:"target_os,omitempty"`
	NetworkExposure  string   `json:"network_exposure,omitempty"`
	IngressAuth      string   `json:"ingress_auth,omitempty"`
	EnabledFeatures  []string `json:"enabled_features,omitempty"`
	DisabledFeatures []string `json:"disabled_features,omitempty"`
	Notes            string   `json:"notes,omitempty"`
}

// IsEmpty reports whether all fields of DeploymentContext are unset.
func (d *DeploymentContext) IsEmpty() bool {
	if d == nil {
		return true
	}
	return strings.TrimSpace(d.TargetOS) == "" &&
		strings.TrimSpace(d.NetworkExposure) == "" &&
		strings.TrimSpace(d.IngressAuth) == "" &&
		len(d.EnabledFeatures) == 0 &&
		len(d.DisabledFeatures) == 0 &&
		strings.TrimSpace(d.Notes) == ""
}

// Normalize trims whitespace, deduplicates feature lists, and redacts/bounds notes.
func (d *DeploymentContext) Normalize() {
	if d == nil {
		return
	}
	d.TargetOS = strings.ToLower(strings.TrimSpace(d.TargetOS))
	d.NetworkExposure = strings.TrimSpace(d.NetworkExposure)
	d.IngressAuth = strings.TrimSpace(d.IngressAuth)
	d.EnabledFeatures = cleanStringSlice(d.EnabledFeatures)
	d.DisabledFeatures = cleanStringSlice(d.DisabledFeatures)
	if notes := strings.TrimSpace(d.Notes); notes != "" {
		d.Notes = RedactSecrets(truncateText(notes, maxContextNoteBytes))
	} else {
		d.Notes = ""
	}
}

// Clone returns a deep copy of DeploymentContext (or nil when empty).
func (d *DeploymentContext) Clone() *DeploymentContext {
	if d == nil {
		return nil
	}
	cp := *d
	cp.EnabledFeatures = append([]string(nil), d.EnabledFeatures...)
	cp.DisabledFeatures = append([]string(nil), d.DisabledFeatures...)
	cp.Normalize()
	if cp.IsEmpty() {
		return nil
	}
	return &cp
}

// MergeDeploymentContext overlays non-empty fields from override onto base.
func MergeDeploymentContext(base, override *DeploymentContext) *DeploymentContext {
	if base == nil && override == nil {
		return nil
	}
	var out DeploymentContext
	if base != nil {
		out = *base
		out.EnabledFeatures = append([]string(nil), base.EnabledFeatures...)
		out.DisabledFeatures = append([]string(nil), base.DisabledFeatures...)
	}
	if override != nil {
		if v := strings.TrimSpace(override.TargetOS); v != "" {
			out.TargetOS = v
		}
		if v := strings.TrimSpace(override.NetworkExposure); v != "" {
			out.NetworkExposure = v
		}
		if v := strings.TrimSpace(override.IngressAuth); v != "" {
			out.IngressAuth = v
		}
		if len(override.EnabledFeatures) > 0 {
			out.EnabledFeatures = append([]string(nil), override.EnabledFeatures...)
		}
		if len(override.DisabledFeatures) > 0 {
			out.DisabledFeatures = append([]string(nil), override.DisabledFeatures...)
		}
		if v := strings.TrimSpace(override.Notes); v != "" {
			out.Notes = v
		}
	}
	out.Normalize()
	if out.IsEmpty() {
		return nil
	}
	return &out
}

func cleanStringSlice(items []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// ProductContextFile is the JSON schema for `--context-file` and auto-discovered
// `<repo>/.izyan/context.json` files. Deployment fields may be nested under
// `deployment_context` or supplied at the top level for convenience.
type ProductContextFile struct {
	Component         string             `json:"component,omitempty"`
	GOOS              string             `json:"goos,omitempty"`
	GOARCH            string             `json:"goarch,omitempty"`
	BuildTags         []string           `json:"build_tags,omitempty"`
	TargetPackages    []string           `json:"target_packages,omitempty"`
	ContextNote       string             `json:"context_note,omitempty"`
	DeploymentContext *DeploymentContext `json:"deployment_context,omitempty"`
	// Optional top-level shorthand mirrors of DeploymentContext fields.
	TargetOS         string   `json:"target_os,omitempty"`
	NetworkExposure  string   `json:"network_exposure,omitempty"`
	IngressAuth      string   `json:"ingress_auth,omitempty"`
	EnabledFeatures  []string `json:"enabled_features,omitempty"`
	DisabledFeatures []string `json:"disabled_features,omitempty"`
	Notes            string   `json:"notes,omitempty"`
}

// ReadProductContextFile parses a JSON product/deployment context file into a
// base TriageInput layer.
func ReadProductContextFile(path string) (TriageInput, error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return TriageInput{}, err
	}
	var doc ProductContextFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return TriageInput{}, fmt.Errorf("harness: parse context file %s: %w", path, err)
	}
	topDC := &DeploymentContext{
		TargetOS:         doc.TargetOS,
		NetworkExposure:  doc.NetworkExposure,
		IngressAuth:      doc.IngressAuth,
		EnabledFeatures:  doc.EnabledFeatures,
		DisabledFeatures: doc.DisabledFeatures,
		Notes:            doc.Notes,
	}
	dc := MergeDeploymentContext(topDC, doc.DeploymentContext)
	in := TriageInput{
		Component:         doc.Component,
		GOOS:              doc.GOOS,
		GOARCH:            doc.GOARCH,
		BuildTags:         doc.BuildTags,
		TargetPackages:    doc.TargetPackages,
		ContextNote:       doc.ContextNote,
		DeploymentContext: dc,
	}
	in.Normalize()
	return in, nil
}

// ApplyProductContext overlays a product context file (explicit contextFile, or
// auto-discovered `<repo>/.izyan/context.json` when present) underneath `in`, so
// explicit CLI flags and input.json values always take precedence.
func ApplyProductContext(in TriageInput, explicitContextFile string) (TriageInput, string, error) {
	ctxFile := strings.TrimSpace(explicitContextFile)
	if ctxFile == "" {
		ctxFile = strings.TrimSpace(in.ContextFile)
	}
	explicit := ctxFile != ""
	if !explicit && strings.TrimSpace(in.RepoPath) != "" {
		cand := filepath.Join(strings.TrimSpace(in.RepoPath), filepath.FromSlash(DefaultRepoContextFile))
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			ctxFile = cand
		}
	}
	if ctxFile == "" {
		return in, "", nil
	}
	base, err := ReadProductContextFile(ctxFile)
	if err != nil {
		return in, ctxFile, err
	}
	merged := MergeInput(base, in)
	merged.ContextFile = ctxFile
	merged.Normalize()
	return merged, ctxFile, nil
}

// TriageInput is the canonical open-source Step 1 contract (input.json).
// Corporate tracker parsers and custom artifact downloaders stay outside the
// repository and communicate with izyan through this JSON schema via
// --input, --intake-cmd, and --artifact-resolver-cmd.
type TriageInput struct {
	SchemaVersion     string             `json:"schema_version"`
	CaseID            string             `json:"case_id,omitempty"`
	VulnID            string             `json:"vuln_id,omitempty"`
	VulnIDs           []string           `json:"vuln_ids,omitempty"`
	VulnFile          string             `json:"vuln_file,omitempty"`
	OSVURL            string             `json:"osv_url,omitempty"`
	RepoPath          string             `json:"repo_path"`
	Commit            string             `json:"commit,omitempty"`
	BinaryPath        string             `json:"binary_path,omitempty"`
	DistributionPath  string             `json:"distribution_path,omitempty"`
	ArtifactURL       string             `json:"artifact_url,omitempty"`
	GoVersion         string             `json:"go_version,omitempty"`
	GOOS              string             `json:"goos,omitempty"`
	GOARCH            string             `json:"goarch,omitempty"`
	BuildTags         []string           `json:"build_tags,omitempty"`
	TargetPackages    []string           `json:"target_packages,omitempty"`
	ContextFile       string             `json:"context_file,omitempty"`
	DeploymentContext *DeploymentContext `json:"deployment_context,omitempty"`
	Component         string             `json:"component,omitempty"`
	ContextNote       string             `json:"context_note,omitempty"`
}

// Normalize canonicalizes whitespace, schema version, vuln ID fields, and
// redacts/bounds untrusted context notes.
func (in *TriageInput) Normalize() {
	if in == nil {
		return
	}
	in.SchemaVersion = InputSchemaVersion
	in.CaseID = strings.TrimSpace(in.CaseID)
	in.VulnID = strings.TrimSpace(in.VulnID)
	in.VulnFile = strings.TrimSpace(in.VulnFile)
	in.OSVURL = strings.TrimSpace(in.OSVURL)
	in.RepoPath = strings.TrimSpace(in.RepoPath)
	in.Commit = strings.TrimSpace(in.Commit)
	in.BinaryPath = strings.TrimSpace(in.BinaryPath)
	in.DistributionPath = strings.TrimSpace(in.DistributionPath)
	in.ArtifactURL = strings.TrimSpace(in.ArtifactURL)
	in.GoVersion = strings.TrimSpace(in.GoVersion)
	in.GOOS = strings.TrimSpace(in.GOOS)
	in.GOARCH = strings.TrimSpace(in.GOARCH)
	in.ContextFile = strings.TrimSpace(in.ContextFile)
	in.Component = strings.TrimSpace(in.Component)
	if in.DeploymentContext != nil {
		in.DeploymentContext = in.DeploymentContext.Clone()
		if in.GOOS == "" && in.DeploymentContext != nil && in.DeploymentContext.TargetOS != "" {
			in.GOOS = in.DeploymentContext.TargetOS
		}
	}
	in.TargetPackages = cleanStringSlice(in.TargetPackages)

	var cleanedIDs []string
	seenID := map[string]bool{}
	addID := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seenID[id] {
			return
		}
		seenID[id] = true
		cleanedIDs = append(cleanedIDs, id)
	}
	if in.VulnID != "" {
		addID(in.VulnID)
	}
	for _, id := range in.VulnIDs {
		addID(id)
	}
	in.VulnIDs = cleanedIDs
	if in.VulnID == "" && len(cleanedIDs) > 0 {
		in.VulnID = cleanedIDs[0]
	}

	var cleanedTags []string
	for _, t := range in.BuildTags {
		if t = strings.TrimSpace(t); t != "" {
			cleanedTags = append(cleanedTags, t)
		}
	}
	in.BuildTags = cleanedTags

	if note := strings.TrimSpace(in.ContextNote); note != "" {
		in.ContextNote = RedactSecrets(truncateText(note, maxContextNoteBytes))
	} else {
		in.ContextNote = ""
	}
}

// PrimaryVulnID returns the primary vulnerability identifier to analyze.
func (in TriageInput) PrimaryVulnID() string {
	if id := strings.TrimSpace(in.VulnID); id != "" {
		return id
	}
	for _, id := range in.VulnIDs {
		if id = strings.TrimSpace(id); id != "" {
			return id
		}
	}
	return ""
}

// Validate checks minimum required fields for Step 2 execution.
func (in TriageInput) Validate() error {
	if strings.TrimSpace(in.RepoPath) == "" {
		return errors.New("triage input: repo_path is required")
	}
	if in.PrimaryVulnID() == "" && strings.TrimSpace(in.VulnFile) == "" {
		return errors.New("triage input: vuln_id (or vuln_ids) or vuln_file is required")
	}
	return nil
}

// MergeInput overlays non-empty fields from override onto base.
func MergeInput(base, override TriageInput) TriageInput {
	out := base
	if v := strings.TrimSpace(override.CaseID); v != "" {
		out.CaseID = v
	}
	if v := strings.TrimSpace(override.VulnID); v != "" {
		out.VulnID = v
		out.VulnIDs = nil
	}
	if len(override.VulnIDs) > 0 {
		out.VulnIDs = append([]string(nil), override.VulnIDs...)
		if strings.TrimSpace(override.VulnID) == "" {
			out.VulnID = ""
		}
	}
	if v := strings.TrimSpace(override.VulnFile); v != "" {
		out.VulnFile = v
	}
	if v := strings.TrimSpace(override.OSVURL); v != "" {
		out.OSVURL = v
	}
	if v := strings.TrimSpace(override.RepoPath); v != "" {
		out.RepoPath = v
	}
	if v := strings.TrimSpace(override.Commit); v != "" {
		out.Commit = v
	}
	if v := strings.TrimSpace(override.BinaryPath); v != "" {
		out.BinaryPath = v
	}
	if v := strings.TrimSpace(override.DistributionPath); v != "" {
		out.DistributionPath = v
	}
	if v := strings.TrimSpace(override.ArtifactURL); v != "" {
		out.ArtifactURL = v
	}
	if v := strings.TrimSpace(override.GoVersion); v != "" {
		out.GoVersion = v
	}
	if v := strings.TrimSpace(override.GOOS); v != "" {
		out.GOOS = v
	}
	if v := strings.TrimSpace(override.GOARCH); v != "" {
		out.GOARCH = v
	}
	if len(override.BuildTags) > 0 {
		out.BuildTags = append([]string(nil), override.BuildTags...)
	}
	if len(override.TargetPackages) > 0 {
		out.TargetPackages = append([]string(nil), override.TargetPackages...)
	}
	if v := strings.TrimSpace(override.ContextFile); v != "" {
		out.ContextFile = v
	}
	if override.DeploymentContext != nil {
		out.DeploymentContext = MergeDeploymentContext(out.DeploymentContext, override.DeploymentContext)
	}
	if v := strings.TrimSpace(override.Component); v != "" {
		out.Component = v
	}
	if v := strings.TrimSpace(override.ContextNote); v != "" {
		out.ContextNote = v
	}
	out.Normalize()
	return out
}

// CollectFactsRequestFromInput builds a Step 2 request from normalized TriageInput.
func CollectFactsRequestFromInput(in TriageInput) CollectFactsRequest {
	in.Normalize()
	return CollectFactsRequest{
		CaseID:            in.CaseID,
		RepoDir:           in.RepoPath,
		Commit:            in.Commit,
		Component:         in.Component,
		ContextNote:       in.ContextNote,
		ContextFile:       in.ContextFile,
		DeploymentContext: in.DeploymentContext.Clone(),
		TargetPackages:    append([]string(nil), in.TargetPackages...),
		VulnID:            in.PrimaryVulnID(),
		VulnFile:          in.VulnFile,
		OSVURL:            in.OSVURL,
		GOOS:              in.GOOS,
		GOARCH:            in.GOARCH,
		BuildTags:         in.BuildTags,
		BinaryPath:        in.BinaryPath,
		DistributionPath:  in.DistributionPath,
		ArtifactURL:       in.ArtifactURL,
		GoVersion:         in.GoVersion,
	}
}

// ReadInput reads a TriageInput JSON document from path (or "-" for stdin).
func ReadInput(path string) (TriageInput, error) {
	return ReadInputFrom(path, os.Stdin)
}

// ReadInputFrom reads a TriageInput JSON document from path (or "-" from r).
func ReadInputFrom(path string, r io.Reader) (TriageInput, error) {
	var raw []byte
	var err error
	if strings.TrimSpace(path) == "-" {
		if r == nil {
			return TriageInput{}, errors.New("harness: nil stdin reader")
		}
		raw, err = io.ReadAll(io.LimitReader(r, maxExternalCmdOutput+1))
		if err != nil {
			return TriageInput{}, fmt.Errorf("harness: read input from stdin: %w", err)
		}
		if len(raw) > maxExternalCmdOutput {
			return TriageInput{}, fmt.Errorf("harness: stdin input exceeds %d bytes", maxExternalCmdOutput)
		}
	} else {
		raw, err = os.ReadFile(path)
		if err != nil {
			return TriageInput{}, err
		}
	}
	var in TriageInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return TriageInput{}, fmt.Errorf("harness: parse input %s: %w", path, err)
	}
	in.Normalize()
	return in, nil
}

// WriteInput serializes TriageInput to path as formatted JSON.
func WriteInput(path string, in TriageInput) error {
	in.Normalize()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// RunIntakeCommand executes an external intake adapter command (extension point)
// that parses arbitrary tracker exports/tickets and emits TriageInput JSON on stdout.
func RunIntakeCommand(ctx context.Context, cmdLine string, stdinData []byte) (TriageInput, error) {
	cmdLine = strings.TrimSpace(cmdLine)
	if cmdLine == "" {
		return TriageInput{}, errors.New("harness intake-cmd: command is empty")
	}
	out, err := runExternalShell(ctx, cmdLine, stdinData)
	if err != nil {
		return TriageInput{}, fmt.Errorf("harness intake-cmd: %w", err)
	}
	var in TriageInput
	if err := json.Unmarshal(out, &in); err != nil {
		return TriageInput{}, fmt.Errorf("harness intake-cmd: parse stdout as triage-input JSON: %w", err)
	}
	in.Normalize()
	return in, nil
}

// RunArtifactResolverCommand invokes an external artifact resolver command
// (extension point) with TriageInput JSON on stdin. Stdout may be either a
// plain local path or a JSON object {"binary_path": "..."}.
func RunArtifactResolverCommand(ctx context.Context, cmdLine string, in TriageInput) (string, error) {
	cmdLine = strings.TrimSpace(cmdLine)
	if cmdLine == "" {
		return "", errors.New("harness artifact-resolver-cmd: command is empty")
	}
	in.Normalize()
	payload, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	out, err := runExternalShell(ctx, cmdLine, payload)
	if err != nil {
		return "", fmt.Errorf("harness artifact-resolver-cmd: %w", err)
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return "", errors.New("harness artifact-resolver-cmd: command produced empty stdout")
	}
	resolved := trimmed
	if strings.HasPrefix(trimmed, "{") {
		var resp struct {
			BinaryPath string `json:"binary_path"`
			Path       string `json:"path"`
		}
		if err := json.Unmarshal([]byte(trimmed), &resp); err != nil {
			return "", fmt.Errorf("harness artifact-resolver-cmd: parse JSON stdout: %w", err)
		}
		resolved = strings.TrimSpace(resp.BinaryPath)
		if resolved == "" {
			resolved = strings.TrimSpace(resp.Path)
		}
	} else {
		// Use the first non-empty line when plain text path is returned.
		for _, line := range strings.Split(trimmed, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				resolved = line
				break
			}
		}
	}
	if resolved == "" {
		return "", errors.New("harness artifact-resolver-cmd: resolved binary_path is empty")
	}
	if _, err := os.Stat(resolved); err != nil {
		return "", fmt.Errorf("harness artifact-resolver-cmd: resolved path %q: %w", resolved, err)
	}
	return resolved, nil
}

func runExternalShell(ctx context.Context, cmdLine string, stdinData []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", cmdLine)
	if len(stdinData) > 0 {
		cmd.Stdin = bytes.NewReader(stdinData)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, limit: maxExternalCmdOutput}
	cmd.Stderr = &limitedBuffer{buf: &stderr, limit: 16 * 1024}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(RedactSecrets(stderr.String()))
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, truncateText(msg, 400))
		}
		return nil, err
	}
	return bytes.TrimSpace(stdout.Bytes()), nil
}

type limitedBuffer struct {
	buf   *bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

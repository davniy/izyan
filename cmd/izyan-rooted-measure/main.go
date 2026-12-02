// izyan-rooted-measure is the separately provisioned private measurement
// worker for rooted pass-one build attestations. It owns its signing key and
// immutable input configuration, listens on a restricted Unix socket and
// answers exactly one request shape: the exact prepared request bytes plus a
// returned-byte allowance. It has no sign-bytes, sign-table, path, argv,
// environment or arbitrary-root endpoint.
//
//	izyan-rooted-measure --config <worker-config.json>
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/rootedproof"
)

const workerConfigMaxBytes = 1 << 20

// workerFileConfig is the operator-supplied immutable configuration. It names
// private host paths only; none of them is accepted from the socket.
type workerFileConfig struct {
	Socket              string                            `json:"socket"`
	SocketGroup         string                            `json:"socket_group,omitempty"`
	Attempt             int                               `json:"attempt"`
	ExpectedRequestFile string                            `json:"expected_request_file"`
	Checkout            evidencetools.RootedInputPin      `json:"checkout"`
	ModuleStore         evidencetools.RootedInputPin      `json:"module_store"`
	Toolchain           evidencetools.RootedToolchainPin  `json:"toolchain"`
	ScratchRoot         string                            `json:"scratch_root"`
	GoBinary            string                            `json:"go_binary,omitempty"`
	TrustEpoch          string                            `json:"trust_epoch"`
	KeyID               string                            `json:"key_id"`
	PrivateKeyFile      string                            `json:"private_key_file"`
	Limits              *evidencetools.RootedWorkerLimits `json:"limits,omitempty"`
	Census              *workerCensusFileConfig           `json:"census,omitempty"`
}

// workerCensusFileConfig provisions the pass-two frame independently of the
// pass-one request. The census signer key is read from its own file; raw
// source, argv, paths and environment are never accepted here.
type workerCensusFileConfig struct {
	Observation    rootedproof.ObservationIdentity `json:"observation"`
	CallID         string                          `json:"call_id"`
	CaseDigest     string                          `json:"case_digest"`
	BatchDigest    string                          `json:"batch_digest"`
	ScopeDigest    string                          `json:"scope_digest"`
	KeyID          string                          `json:"key_id"`
	PrivateKeyFile string                          `json:"private_key_file"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "izyan-rooted-measure:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("izyan-rooted-measure", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var configPath string
	fs.StringVar(&configPath, "config", "", "private worker configuration file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if configPath == "" {
		return fmt.Errorf("--config is required")
	}
	fileConfig, err := loadWorkerFileConfig(configPath)
	if err != nil {
		return err
	}
	privateKey, err := loadWorkerKey(fileConfig.PrivateKeyFile)
	if err != nil {
		return err
	}
	requestBytes, err := readBoundedRegularFile(fileConfig.ExpectedRequestFile, evidencetools.RootedInstalledMaxReturnedBytes)
	if err != nil {
		return fmt.Errorf("expected request file: %w", err)
	}
	limits := evidencetools.DefaultRootedWorkerLimits()
	if fileConfig.Limits != nil {
		limits = *fileConfig.Limits
	}
	var censusObservation *rootedproof.ObservationIdentity
	censusCallID, censusCaseDigest, censusBatchDigest, censusScopeDigest := "", "", "", ""
	censusKeyID := ""
	var censusPrivateKey ed25519.PrivateKey
	if fileConfig.Census != nil {
		observation := fileConfig.Census.Observation
		censusObservation = &observation
		censusCallID = fileConfig.Census.CallID
		censusCaseDigest = fileConfig.Census.CaseDigest
		censusBatchDigest = fileConfig.Census.BatchDigest
		censusScopeDigest = fileConfig.Census.ScopeDigest
		censusKeyID = fileConfig.Census.KeyID
		if fileConfig.Census.PrivateKeyFile == "" {
			return fmt.Errorf("census private_key_file is required")
		}
		censusPrivateKey, err = loadWorkerKey(fileConfig.Census.PrivateKeyFile)
		if err != nil {
			return fmt.Errorf("census private key: %w", err)
		}
	}
	worker, err := evidencetools.NewRootedBuildWorker(evidencetools.RootedBuildWorkerConfig{
		Attempt:           fileConfig.Attempt,
		ExpectedRequest:   requestBytes,
		Checkout:          fileConfig.Checkout,
		ModuleStore:       fileConfig.ModuleStore,
		Toolchain:         fileConfig.Toolchain,
		ScratchRoot:       fileConfig.ScratchRoot,
		GoBinary:          fileConfig.GoBinary,
		TrustEpoch:        fileConfig.TrustEpoch,
		KeyID:             fileConfig.KeyID,
		PrivateKey:        privateKey,
		Limits:            limits,
		CensusObservation: censusObservation,
		CensusCallID:      censusCallID,
		CensusCaseDigest:  censusCaseDigest,
		CensusBatchDigest: censusBatchDigest,
		CensusScopeDigest: censusScopeDigest,
		CensusKeyID:       censusKeyID,
		CensusPrivateKey:  censusPrivateKey,
	})
	if err != nil {
		return err
	}
	if !filepath.IsAbs(fileConfig.Socket) {
		return fmt.Errorf("worker socket path must be absolute")
	}
	listener, err := net.Listen("unix", fileConfig.Socket)
	if err != nil {
		return fmt.Errorf("worker socket: %w", err)
	}
	defer listener.Close()
	if err := applySocketAccess(fileConfig.Socket, fileConfig.SocketGroup); err != nil {
		return fmt.Errorf("worker socket access: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintln(os.Stderr, "izyan-rooted-measure: serving")
	return evidencetools.ServeRootedMeasurement(ctx, listener, worker)
}

func loadWorkerFileConfig(path string) (workerFileConfig, error) {
	var out workerFileConfig
	if !filepath.IsAbs(path) {
		return out, fmt.Errorf("worker configuration path must be absolute")
	}
	raw, err := readBoundedRegularFile(path, workerConfigMaxBytes)
	if err != nil {
		return out, fmt.Errorf("worker configuration: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, fmt.Errorf("worker configuration: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return out, fmt.Errorf("worker configuration: trailing content")
	}
	if out.Socket == "" || out.ExpectedRequestFile == "" || out.ScratchRoot == "" || out.PrivateKeyFile == "" {
		return out, fmt.Errorf("worker configuration requires socket, expected_request_file, scratch_root and private_key_file")
	}
	return out, nil
}

func loadWorkerKey(path string) (ed25519.PrivateKey, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("private key path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("private key must be a regular file, not a symlink")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("private key permissions must not grant group or other access")
	}
	raw, err := readBoundedRegularFile(path, 256)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	seed, err := hex.DecodeString(string(bytes.TrimSpace(raw)))
	if err != nil {
		return nil, fmt.Errorf("private key is not hex")
	}
	switch len(seed) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(seed), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(seed), nil
	default:
		return nil, fmt.Errorf("private key must be a 32-byte seed or a 64-byte Ed25519 key")
	}
}

func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("path must be a regular file")
	}
	if info.Size() < 0 || info.Size() > limit {
		return nil, fmt.Errorf("file exceeds the %d-byte limit", limit)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	out, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, errors.New("file grew past its checked size")
	}
	return out, nil
}

// applySocketAccess gives the worker-owned socket a restricted access policy.
// The default is owner-only mode 0600. An explicit producer group keeps the
// signing key private to the worker while allowing only that group to
// connect: the socket becomes owner/group mode 0660 with the configured group
// as its group owner.
func applySocketAccess(path, group string) error {
	if group == "" {
		return os.Chmod(path, 0o600)
	}
	entry, err := user.LookupGroup(group)
	if err != nil {
		return fmt.Errorf("unknown producer group %q: %w", group, err)
	}
	gid, err := strconv.Atoi(entry.Gid)
	if err != nil || gid < 0 {
		return fmt.Errorf("producer group %q has an invalid gid", group)
	}
	if err := os.Chown(path, -1, gid); err != nil {
		return fmt.Errorf("set producer group on socket: %w", err)
	}
	return os.Chmod(path, 0o660)
}

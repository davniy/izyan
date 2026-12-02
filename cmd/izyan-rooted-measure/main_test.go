package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/evidencetools"
	"github.com/davniy/izyan/internal/rootedproof"
)

func cliTestDigest() string { return strings.Repeat("ab", 32) }

func cliTestRequest(observationID string) rootedproof.BuildRequest {
	digest := cliTestDigest()
	return rootedproof.BuildRequest{
		Schema:  rootedproof.SchemaBuildRequest,
		Variant: rootedproof.VariantOperation,
		Observation: rootedproof.ObservationIdentity{
			RunID:         "cli-run",
			Attempt:       1,
			SessionID:     "cli-session",
			Role:          "triage",
			Phase:         "pass-one",
			Tool:          "rooted-build-attestation",
			ObservationID: observationID,
		},
		PolicyEpoch: "cli-epoch",
		Case: rootedproof.BuildCaseScope{
			FindingID:           "cli-finding",
			InputDigest:         digest,
			ContentDigest:       digest,
			Revision:            "revision",
			PreparedScopeDigest: digest,
			TargetIdentity:      "linux/amd64",
			ProfileDigest:       digest,
		},
		Configuration: rootedproof.ConfigurationPolicy{
			Digest: digest,
			Mode:   rootedproof.ConfigurationSourceDefaultsOnly,
		},
		Root: rootedproof.BuildRoot{
			Kind:       rootedproof.BuildRootLibraryAPI,
			ModuleRoot: ".",
			Entrypoint: ".",
			ImportPath: "example.com/cliworker",
		},
		Build: rootedproof.ExpectedBuild{
			MeasuredIdentity:  digest,
			EffectiveIdentity: digest,
			Toolchain: rootedproof.ToolchainPin{
				Version: "go1.0",
				Digest:  digest,
			},
			GOOS:             "linux",
			GOARCH:           "amd64",
			Tags:             []string{},
			PlatformFeatures: []string{"GOAMD64=v1", "GOEXPERIMENT="},
			CGO:              "0",
			ModuleMode:       "readonly",
			WorkspaceMode:    "off",
			VendorMode:       "off",
			OverlayPolicy:    "none",
			Replacements:     []rootedproof.Replacement{},
			Language: rootedproof.LanguagePolicy{
				GoVersion:       "1.0",
				Experiments:     []string{},
				SourceSelection: "go_directive",
			},
			PackageArgv: []string{"list", "-deps", "-json", "-mod=readonly", "."},
			ModuleArgv:  []string{"list", "-m", "-json", "-mod=readonly", "all"},
		},
		Inputs: rootedproof.BuildInputs{
			AdvisoryDigest:          digest,
			ReviewedMaterialDigests: []string{},
			AffectedIndices:         []int{},
			BranchUniverse:          []rootedproof.BranchKey{},
			ServicedKeys:            []rootedproof.BranchKey{},
			LookupKeys:              []rootedproof.LookupKey{},
		},
		Operation: &rootedproof.OperationBuildPins{RequirementHashes: []string{}},
	}
}

func cliTestEncode(t *testing.T, request rootedproof.BuildRequest) []byte {
	t.Helper()
	raw, err := rootedproof.EncodeCanonical(request)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	if _, err := rootedproof.DecodeBuildRequest(raw); err != nil {
		t.Fatalf("request is not valid: %v", err)
	}
	return raw
}

func cliTestWorker(t *testing.T, expected []byte) *evidencetools.RootedBuildWorker {
	t.Helper()
	base := t.TempDir()
	toolchain := filepath.Join(base, "toolchain")
	if err := os.MkdirAll(filepath.Join(toolchain, "bin"), 0o755); err != nil {
		t.Fatalf("toolchain dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(toolchain, "bin", "go"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("toolchain binary: %v", err)
	}
	for _, name := range []string{"checkout", "module-store", "scratch"} {
		if err := os.Mkdir(filepath.Join(base, name), 0o755); err != nil {
			t.Fatalf("%s dir: %v", name, err)
		}
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	worker, err := evidencetools.NewRootedBuildWorker(evidencetools.RootedBuildWorkerConfig{
		Attempt:         1,
		ExpectedRequest: expected,
		Checkout:        evidencetools.RootedInputPin{Root: filepath.Join(base, "checkout"), TreeDigest: cliTestDigest()},
		ModuleStore:     evidencetools.RootedInputPin{Root: filepath.Join(base, "module-store"), TreeDigest: cliTestDigest()},
		Toolchain:       evidencetools.RootedToolchainPin{Root: toolchain, TreeDigest: cliTestDigest(), Version: "go1.0"},
		ScratchRoot:     filepath.Join(base, "scratch"),
		TrustEpoch:      "cli-epoch",
		KeyID:           "cli-key",
		PrivateKey:      privateKey,
		Limits:          evidencetools.DefaultRootedWorkerLimits(),
	})
	if err != nil {
		t.Fatalf("worker: %v", err)
	}
	return worker
}

func TestRootedBuildWorkerConfigFile(t *testing.T) {
	t.Run("missing flag", func(t *testing.T) {
		if err := run(nil); err == nil {
			t.Fatal("run without --config succeeded")
		}
	})
	t.Run("empty config", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "worker.json")
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadWorkerFileConfig(path); err == nil {
			t.Fatal("empty worker configuration was accepted")
		}
	})
	t.Run("unknown field", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "worker.json")
		if err := os.WriteFile(path, []byte(`{"socket":"/tmp/x","attempt":1,"unknown":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadWorkerFileConfig(path); err == nil {
			t.Fatal("worker configuration with an unknown field was accepted")
		}
	})
	t.Run("loose key permissions", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "key.hex")
		if err := os.WriteFile(path, []byte(strings.Repeat("00", 32)), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadWorkerKey(path); err == nil {
			t.Fatal("group-readable key file was accepted")
		}
	})
	t.Run("relative paths", func(t *testing.T) {
		if _, err := loadWorkerFileConfig("worker.json"); err == nil {
			t.Fatal("relative configuration path was accepted")
		}
		if _, err := loadWorkerKey("key.hex"); err == nil {
			t.Fatal("relative key path was accepted")
		}
	})
}

func TestRootedBuildWorkerSocket(t *testing.T) {
	expected := cliTestEncode(t, cliTestRequest("observation-expected"))
	foreign := cliTestEncode(t, cliTestRequest("observation-foreign"))
	worker := cliTestWorker(t, expected)

	dir, err := os.MkdirTemp("", "izrm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- evidencetools.ServeRootedMeasurement(ctx, listener, worker) }()
	defer func() {
		cancel()
		_ = listener.Close()
		if err := <-served; err != nil {
			t.Fatalf("serve: %v", err)
		}
	}()

	client := evidencetools.RootedSocketClient{SocketPath: socket, Timeout: 10 * time.Second}
	if _, err := client.MeasureRootedBuild(ctx, foreign, evidencetools.RootedInstalledMaxReturnedBytes); !errors.Is(err, evidencetools.ErrRootedRequestRefused) {
		t.Fatalf("foreign request error = %v, want request refusal sentinel", err)
	}
	if _, err := client.MeasureRootedBuild(ctx, expected, evidencetools.RootedInstalledMaxReturnedBytes); !errors.Is(err, evidencetools.ErrRootedInputDrift) {
		t.Fatalf("expected request without pinned inputs error = %v, want input drift sentinel", err)
	}

	t.Run("invalid frame", func(t *testing.T) {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		header := make([]byte, 4+1+8+4)
		copy(header, "NOPE")
		header[4] = 1
		binary.BigEndian.PutUint64(header[5:13], uint64(evidencetools.RootedInstalledMaxReturnedBytes))
		binary.BigEndian.PutUint32(header[13:17], 1)
		if _, err := conn.Write(header); err != nil {
			t.Fatalf("write: %v", err)
		}
		response := make([]byte, 5)
		if _, err := io.ReadFull(conn, response); err != nil {
			t.Fatalf("read: %v", err)
		}
		if response[0] != 1 {
			t.Fatalf("status = %d, want refusal", response[0])
		}
		code := make([]byte, binary.BigEndian.Uint32(response[1:5]))
		if _, err := io.ReadFull(conn, code); err != nil {
			t.Fatalf("read code: %v", err)
		}
		if string(code) != "protocol" {
			t.Fatalf("refusal code = %q, want protocol", code)
		}
	})
}

func TestRootedBuildWorkerCLIKeyFile(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	path := filepath.Join(t.TempDir(), "key.hex")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(seed)), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := loadWorkerKey(path)
	if err != nil {
		t.Fatalf("seed key: %v", err)
	}
	if len(key) != ed25519.PrivateKeySize || !key.Public().(ed25519.PublicKey).Equal(ed25519.NewKeyFromSeed(seed).Public()) {
		t.Fatal("seed key was not derived as an Ed25519 key")
	}
}

func TestRootedBuildWorkerSocketGroup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.sock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := applySocketAccess(path, ""); err != nil {
		t.Fatalf("default access: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("default socket mode = %o, want 600", info.Mode().Perm())
	}

	current, err := user.Current()
	if err != nil {
		t.Skipf("current user unavailable: %v", err)
	}
	groups, err := current.GroupIds()
	if err != nil || len(groups) == 0 {
		t.Skipf("current user groups unavailable: %v", err)
	}
	group, err := user.LookupGroupId(groups[0])
	if err != nil {
		t.Skipf("primary group unavailable: %v", err)
	}
	if err := applySocketAccess(path, group.Name); err != nil {
		t.Fatalf("producer group access: %v", err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Fatalf("producer-group socket mode = %o, want 660", info.Mode().Perm())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("stat_t unavailable")
	}
	wantGID, err := strconv.Atoi(group.Gid)
	if err != nil {
		t.Fatal(err)
	}
	if int(stat.Gid) != wantGID {
		t.Fatalf("socket gid = %d, want %d", stat.Gid, wantGID)
	}
	if err := applySocketAccess(path, "izyan-no-such-producer-group"); err == nil {
		t.Fatal("unknown producer group was accepted")
	}
}

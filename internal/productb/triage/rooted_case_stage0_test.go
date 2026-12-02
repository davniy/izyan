package triage

import (
	"testing"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/domain"
	"github.com/davniy/izyan/internal/productb/vulnerability"
	"github.com/davniy/izyan/internal/rootedproof"
)

func TestRootedCaseInputFromStage0(t *testing.T) {
	advisory := []byte("advisory document")
	digest := hashBytes(advisory)
	index := 0
	requirement := PrerequisiteRequirement{
		AdvisoryDigest: digest, AffectedEntry: "affected[0]", AffectedEntryIndex: &index,
		Kind: PrerequisiteRequirementOperation, Subject: "example.test/lib", Branch: "affected[0]",
	}
	binding := &PrerequisiteRequirementBinding{
		Hash: hashBytes([]byte("binding")), FindingID: "finding-stage0",
		SnapshotHash: "snap", RequestedTarget: &TriageTarget{Kind: TriageTargetSourceSnapshot, SnapshotHash: "snap"},
		Requirements: []PrerequisiteRequirement{requirement},
	}
	scope := &ReleasePackageScope{}
	scopeBinding := &affected.ReleasePackageScopeBinding{
		Scope: affected.ReleasePackageScope{}, Build: domain.BuildContext{},
	}
	s0 := Stage0Result{
		Input:    FindingInput{Finding: Finding{FindingID: "finding-stage0"}},
		Snapshot: SnapshotManifest{ContentHash: "snap", ResolvedRevision: "revision"},
		Advisory: vulnerabilityFrozen(digest, len(advisory)),
		Investigation: InvestigationInputs{
			Records:            []CapturedRecord{{RecordID: "primary", SHA256: digest, Size: int64(len(advisory)), Raw: advisory}},
			RequirementBinding: binding, ReleaseScope: scope, ReleaseScopeBinding: scopeBinding,
			Profile: &TriageProfile{ID: "profile", ConfigurationDigest: "config"},
		},
		BuildTarget: &domain.ProductTarget{GOOS: "linux", GOARCH: "amd64"},
	}
	in, err := RootedCaseInputFromStage0(s0, "run-stage0", RootedCaseProvision{
		Variant: rootedproof.VariantOperation, AffectedEntry: "affected[0]",
		PolicyEpoch: "epoch", Configuration: rootedproof.ConfigurationPolicy{
			Mode: rootedproof.ConfigurationSourceDefaultsOnly, Digest: hashBytes([]byte("config")),
		},
		Toolchain: rootedproof.ToolchainPin{Version: "go1.25.0", Digest: hashBytes([]byte("toolchain"))},
	})
	if err != nil {
		t.Fatal(err)
	}
	if in.Finding.Finding.FindingID != "finding-stage0" || in.RunID != "run-stage0" ||
		in.SessionID == "" || in.Revision != "revision" || string(in.Case.AdvisoryRaw) != string(advisory) ||
		len(in.ReviewedDescriptors) != 1 || in.Case.Target == nil {
		t.Fatalf("mapped input = %+v", in)
	}
	if in.Variant != rootedproof.VariantOperation || in.Attempt != 1 {
		t.Fatalf("variant/attempt = %s/%d", in.Variant, in.Attempt)
	}

	s0.Investigation.Records = nil
	if _, err := RootedCaseInputFromStage0(s0, "run-stage0", RootedCaseProvision{
		Variant: rootedproof.VariantOperation, AffectedEntry: "affected[0]",
		PolicyEpoch: "epoch",
		Toolchain:   rootedproof.ToolchainPin{Version: "go1.25.0", Digest: hashBytes([]byte("toolchain"))},
	}); err == nil {
		t.Fatal("missing advisory bytes were accepted")
	}
}

func vulnerabilityFrozen(digest string, size int) vulnerability.FrozenAdvisory {
	return vulnerability.FrozenAdvisory{SHA256: digest, Size: int64(size)}
}

func TestRootedRunConfigValidate(t *testing.T) {
	policy := rootedproof.TrustPolicy{
		Schema: rootedproof.TrustPolicySchema,
		Epochs: []rootedproof.TrustEpoch{
			{
				Epoch: "epoch", KeyID: "census-key", PublicKey: hashBytes([]byte("census-public")),
				StatementKind: rootedproof.StatementKindCensus, Normalization: rootedproof.FactsNormalization,
			},
			{
				Epoch: "epoch", KeyID: "key", PublicKey: hashBytes([]byte("public")),
				StatementKind: rootedproof.StatementKindBuild, Normalization: rootedproof.SelectionSemantics,
			},
		},
		ProofRules: []string{rootedproof.CensusRules},
	}
	config := RootedRunConfig{
		Socket: "/run/izyan-rooted.sock", Policy: policy,
		Provision: RootedCaseProvision{
			Variant: rootedproof.VariantLauncher, AffectedEntry: "affected[0]",
			PolicyEpoch: "epoch",
			Toolchain:   rootedproof.ToolchainPin{Version: "go1.25.0", Digest: hashBytes([]byte("toolchain"))},
		},
	}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	noSocket := config
	noSocket.Socket = ""
	if err := noSocket.Validate(); err == nil {
		t.Fatal("config without socket was accepted")
	}
	tooLarge := config
	tooLarge.MaxCensusBytes = rootedproof.MaxCensusWireBytes + 1
	if err := tooLarge.Validate(); err == nil {
		t.Fatal("config above the census ceiling was accepted")
	}
	badVariant := config
	badVariant.Provision.Variant = "FOREIGN"
	if err := badVariant.Validate(); err == nil {
		t.Fatal("config with an unsupported variant was accepted")
	}
}

func TestLoadRootedRunConfig(t *testing.T) {
	raw := []byte(`{"socket":"/run/izyan-rooted.sock","policy":{"schema":"rooted-measurement-trust.v1","epochs":[{"epoch":"epoch","key_id":"census-key","public_key":"` + hashBytes([]byte("census-public")) + `","statement_kind":"census-facts","normalization":"go-rooted-facts.v1"},{"epoch":"epoch","key_id":"key","public_key":"` + hashBytes([]byte("public")) + `","statement_kind":"build-selection","normalization":"go-rooted-selection.v1"}],"proof_rules":["rooted-census-rules.v1"]},"provision":{"variant":"launcher","affected_entry":"affected[0]","policy_epoch":"epoch","configuration":{"digest":"` + hashBytes([]byte("config")) + `","mode":"SOURCE_DEFAULTS_ONLY"},"toolchain":{"version":"go1.25.0","digest":"` + hashBytes([]byte("toolchain")) + `"}}}`)
	config, err := LoadRootedRunConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if config.Socket == "" || config.Provision.Variant != rootedproof.VariantLauncher {
		t.Fatalf("config = %+v", config)
	}
	unknown := []byte(`{"socket":"/run/x","unknown":true}`)
	if _, err := LoadRootedRunConfig(unknown); err == nil {
		t.Fatal("unknown config field was accepted")
	}
	duplicate := []byte(`{"socket":"/run/x","socket":"/run/y"}`)
	if _, err := LoadRootedRunConfig(duplicate); err == nil {
		t.Fatal("duplicate config member was accepted")
	}
}

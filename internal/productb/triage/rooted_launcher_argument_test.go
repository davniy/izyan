package triage

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/rootedproof"
)

func rootedLauncherArgumentFixture(t *testing.T, command []string) RootedLauncherArgumentAuthority {
	t.Helper()
	commandDigest, err := rootedproof.LauncherCommandDigest(command)
	if err != nil {
		t.Fatal(err)
	}
	catalogue, catalogueDigest, err := goanalysis.CanonicalLauncherCatalogue([]goanalysis.LauncherSymbol{
		{Package: "net/http", Member: "ListenAndServe"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return RootedLauncherArgumentAuthority{
		ReleaseScopeHash:      hashBytes([]byte("rooted-argument-scope")),
		ProfileID:             "gitleaks-http",
		PrimaryAdvisoryDigest: hashBytes([]byte("rooted-argument-advisory")),
		SourceProfile:         goanalysis.LauncherCensusSourceProfile,
		Catalogue:             catalogue,
		CatalogueDigest:       catalogueDigest,
		Requirements: []LauncherAuthorityRequirement{{
			RequirementSHA256:  hashBytes([]byte("rooted-argument-requirement")),
			AffectedEntryIndex: 0,
			Subject:            "gitleaks",
			Branches:           []string{"affected[0]"},
		}},
		DiagnosticsMode: "http",
		CommandDigest:   commandDigest,
		ConfigurationDigest: rootedLauncherArgumentConfigurationDigest(
			goanalysis.LauncherCensusSourceProfile, "http", "", commandDigest),
		Command: command,
	}
}

func TestRootedLauncherArgumentAuthority(t *testing.T) {
	private := []string{"gitleaks", "detect", "--http", "--canary-token-9f1d"}
	authority := rootedLauncherArgumentFixture(t, private)
	if err := authority.Validate(); err != nil {
		t.Fatalf("valid authority: %v", err)
	}
	projection, err := authority.Projection()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("--canary-token-9f1d")) {
		t.Fatalf("projection leaked a raw argv token: %s", raw)
	}
	if projection.CommandDigest != authority.CommandDigest ||
		projection.ConfigurationDigest != authority.ConfigurationDigest {
		t.Fatalf("projection = %+v", projection)
	}

	changedOrder := rootedLauncherArgumentFixture(t, []string{"gitleaks", "--http", "detect", "--canary-token-9f1d"})
	if changedOrder.CommandDigest == authority.CommandDigest {
		t.Fatal("reordered argv preserved the command digest")
	}
	if changedOrder.ConfigurationDigest == authority.ConfigurationDigest {
		t.Fatal("reordered argv preserved the configuration digest")
	}

	changedArgv0 := rootedLauncherArgumentFixture(t, []string{"/tmp/gitleaks", "detect", "--http", "--canary-token-9f1d"})
	if changedArgv0.ConfigurationDigest == authority.ConfigurationDigest {
		t.Fatal("changed argv[0] preserved the configuration digest")
	}

	stale := authority
	stale.Command = []string{"gitleaks", "detect", "--http", "--dir", "/tmp"}
	if err := stale.Validate(); err == nil {
		t.Fatal("private argv mutation kept a valid command digest")
	}
	badMode := authority
	badMode.DiagnosticsMode = "file"
	if err := badMode.Validate(); err == nil {
		t.Fatal("non-http diagnostics mode was accepted")
	}
	badDir := authority
	badDir.DiagnosticsDir = "/tmp"
	if err := badDir.Validate(); err == nil {
		t.Fatal("http diagnostics mode accepted a directory")
	}
	noArgv0 := authority
	noArgv0.Command = []string{}
	if err := noArgv0.Validate(); err == nil {
		t.Fatal("authority without argv[0] was accepted")
	}
	duplicate := authority
	duplicate.Catalogue = append(append([]goanalysis.LauncherSymbol{}, authority.Catalogue...), authority.Catalogue[0])
	if err := duplicate.Validate(); err == nil {
		t.Fatal("duplicate catalogue entry was accepted")
	}
	hostPath := authority
	hostPath.Requirements = append([]LauncherAuthorityRequirement(nil), authority.Requirements...)
	hostPath.Requirements[0].Branches = []string{"affected[0]@/home/private"}
	if err := hostPath.Validate(); err == nil {
		t.Fatal("host-path branch was accepted")
	}
	control := authority
	control.Requirements = append([]LauncherAuthorityRequirement(nil), authority.Requirements...)
	control.Requirements[0].Branches = []string{"affected[0]\n"}
	if err := control.Validate(); err == nil {
		t.Fatal("control character in a branch was accepted")
	}
	rawAuthority, err := json.Marshal(authority)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawAuthority, []byte("--canary-token-9f1d")) {
		t.Fatalf("authority JSON leaked raw argv: %s", rawAuthority)
	}
}

package triage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const caddyAffectedSymbolsFixture = "testdata/caddy-quic-go-ackhandler-symbols.json"

func loadCaddyAffectedSymbolsFixture(t *testing.T) InvestigationInputs {
	t.Helper()
	in, err := LoadInvestigationInputs(caddyAffectedSymbolsFixture)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	if in.Empty() {
		t.Fatal("fixture with affected_symbols must not be empty")
	}
	if len(in.AffectedSymbols) != 2 {
		t.Fatalf("fixture affected_symbols = %d, want 2", len(in.AffectedSymbols))
	}
	return in
}

func TestAffectedSymbolsFixtureSchemaAndReplay(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	want := []AffectedSymbol{
		{Package: "github.com/quic-go/quic-go/internal/ackhandler", Symbol: "sentPacketHandler.detectAndRemoveAckedPackets", Kind: "method", Role: "vulnerable"},
		{Package: "github.com/quic-go/quic-go/internal/ackhandler", Symbol: "sentPacketHandler.detectLostPathProbes", Kind: "method", Role: "vulnerable"},
	}
	if !reflect.DeepEqual(in.AffectedSymbols, want) {
		t.Fatalf("fixture symbols = %+v", in.AffectedSymbols)
	}
	if names := AffectedSymbolNames(in.AffectedSymbols); !reflect.DeepEqual(names, []string{
		"github.com/quic-go/quic-go/internal/ackhandler.sentPacketHandler.detectAndRemoveAckedPackets",
		"github.com/quic-go/quic-go/internal/ackhandler.sentPacketHandler.detectLostPathProbes",
	}) {
		t.Fatalf("flattened names = %v", names)
	}

	proj := in.Projection()
	if proj.Empty() || len(proj.AffectedSymbols) != 2 {
		t.Fatalf("projection lost symbols: %+v", proj)
	}
	raw, err := json.Marshal(proj)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"affected_symbols"`) {
		t.Fatalf("projection omits affected_symbols: %s", raw)
	}
	var decoded InvestigationProjection
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	replayed, err := decoded.Inputs()
	if err != nil {
		t.Fatalf("replay projection: %v", err)
	}
	if !reflect.DeepEqual(replayed.AffectedSymbols, want) {
		t.Fatalf("replayed symbols = %+v", replayed.AffectedSymbols)
	}

	// The persisted run artifact is the replay authority; it must carry the
	// frozen list unchanged and rehydrate it without a live advisory.
	dir := t.TempDir()
	if err := (ArtifactWriter{}).WriteInvestigationInputs(context.Background(), dir, in); err != nil {
		t.Fatalf("write investigation inputs: %v", err)
	}
	persisted, err := ReadInvestigationProjection(dir)
	if err != nil {
		t.Fatalf("read persisted projection: %v", err)
	}
	if persisted == nil || !reflect.DeepEqual(persisted.AffectedSymbols, want) {
		t.Fatalf("persisted symbols = %+v", persisted)
	}
	fromDisk, err := persisted.Inputs()
	if err != nil {
		t.Fatalf("rehydrate persisted symbols: %v", err)
	}
	if !reflect.DeepEqual(fromDisk.AffectedSymbols, want) {
		t.Fatalf("rehydrated persisted symbols = %+v", fromDisk.AffectedSymbols)
	}
}

func TestAffectedSymbolsAbsentKeepsProjectionAndToolUnchanged(t *testing.T) {
	empty := InvestigationInputs{}
	proj := empty.Projection()
	raw, err := json.Marshal(proj)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "affected_symbols") {
		t.Fatalf("empty projection gained affected_symbols: %s", raw)
	}
	if !proj.Empty() {
		t.Fatalf("empty projection is not empty: %+v", proj)
	}

	finding := FindingInput{Finding: Finding{
		SchemaVersion: FindingSchemaVersion,
		FindingID:     "vex-caddy",
		Vulnerability: Vulnerability{IDs: []string{"CVE-2025-29785"}},
	}}
	without := (&ReadOnlyTools{Finding: finding}).Call(context.Background(), "lookup_advisory", json.RawMessage(`{}`))
	if without.Status != string(ToolStatusOK) {
		t.Fatalf("lookup_advisory without symbols = %s %v", without.Status, without.Limitations)
	}
	var doc map[string]any
	if err := json.Unmarshal(without.Data, &doc); err != nil {
		t.Fatal(err)
	}
	if _, present := doc["pinned_affected_symbols"]; present {
		t.Fatalf("no-symbol lookup gained pinned_affected_symbols: %s", without.Data)
	}
}

func TestAffectedSymbolsExposedToASTToolSurface(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	finding := FindingInput{Finding: Finding{
		SchemaVersion: FindingSchemaVersion,
		FindingID:     "vex-caddy",
		Vulnerability: Vulnerability{IDs: []string{"CVE-2025-29785"}},
	}}
	obs := (&ReadOnlyTools{Finding: finding, Investigation: in}).Call(context.Background(), "lookup_advisory", json.RawMessage(`{}`))
	if obs.Status != string(ToolStatusOK) {
		t.Fatalf("lookup_advisory = %s %v", obs.Status, obs.Limitations)
	}
	var doc struct {
		SymbolsAvailable bool             `json:"symbols_available"`
		Pinned           []AffectedSymbol `json:"pinned_affected_symbols"`
	}
	if err := json.Unmarshal(obs.Data, &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.SymbolsAvailable || !reflect.DeepEqual(doc.Pinned, in.AffectedSymbols) {
		t.Fatalf("pinned symbol surface = available %t %+v", doc.SymbolsAvailable, doc.Pinned)
	}
	if !hasLimitationString(obs.Limitations, "frozen subject list") {
		t.Fatalf("pinned symbol limitation missing: %v", obs.Limitations)
	}
}

func TestAffectedSymbolsValidation(t *testing.T) {
	valid := AffectedSymbol{Package: "github.com/quic-go/quic-go/internal/ackhandler", Symbol: "sentPacketHandler.detectLostPathProbes", Kind: "method", Role: "vulnerable"}
	if err := (InvestigationInputs{AffectedSymbols: []AffectedSymbol{valid}}).Validate(); err != nil {
		t.Fatalf("valid symbol rejected: %v", err)
	}
	tooMany := make([]AffectedSymbol, maxAffectedSymbols+1)
	for i := range tooMany {
		tooMany[i] = AffectedSymbol{Package: "example.com/pkg", Symbol: "S"}
	}
	cases := []struct {
		name    string
		symbols []AffectedSymbol
		want    string
	}{
		{"empty package", []AffectedSymbol{{Symbol: "S"}}, "package is required"},
		{"empty symbol", []AffectedSymbol{{Package: "example.com/pkg"}}, "name is required"},
		{"whitespace package", []AffectedSymbol{{Package: " example.com/pkg", Symbol: "S"}}, "whitespace"},
		{"whitespace symbol", []AffectedSymbol{{Package: "example.com/pkg", Symbol: "S "}}, "whitespace"},
		{"control char", []AffectedSymbol{{Package: "example.com/pkg", Symbol: "S\nX"}}, "control"},
		{"noncanonical package", []AffectedSymbol{{Package: "example.com/../pkg", Symbol: "S"}}, "canonical"},
		{"uppercase kind", []AffectedSymbol{{Package: "example.com/pkg", Symbol: "S", Kind: "Method"}}, "lowercase token"},
		{"bad role", []AffectedSymbol{{Package: "example.com/pkg", Symbol: "S", Role: "sink path"}}, "lowercase token"},
		{"duplicate", []AffectedSymbol{valid, valid}, "duplicates"},
		{"too many", tooMany, "bound"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := (InvestigationInputs{AffectedSymbols: tc.symbols}).Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestAffectedSymbolsTamperFailsClosed(t *testing.T) {
	in := loadCaddyAffectedSymbolsFixture(t)
	dir := t.TempDir()
	if err := (ArtifactWriter{}).WriteInvestigationInputs(context.Background(), dir, in); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, InvestigationInputsArtifactName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw),
		`"package": "github.com/quic-go/quic-go/internal/ackhandler"`,
		`"package": ""`, 1)
	if tampered == string(raw) {
		t.Fatalf("tamper target not found in %s", raw)
	}
	if err := os.WriteFile(path, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInvestigationProjection(dir); err == nil || !strings.Contains(err.Error(), "package is required") {
		t.Fatalf("tampered projection accepted: %v", err)
	}

	// A symbol entry is a closed shape: an extra field is not admitted.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	symbols := doc["affected_symbols"].([]any)
	symbols[0].(map[string]any)["unexpected"] = true
	unknown, _ := json.Marshal(doc)
	if err := os.WriteFile(path, unknown, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInvestigationProjection(dir); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("unknown symbol field accepted: %v", err)
	}
}

func hasLimitationString(limitations []string, want string) bool {
	for _, limitation := range limitations {
		if strings.Contains(limitation, want) {
			return true
		}
	}
	return false
}

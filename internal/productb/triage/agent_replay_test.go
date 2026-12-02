package triage_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/davniy/izyan/internal/productb/triage"
	"github.com/davniy/izyan/internal/productb/verify"
)

func agentTestLoad(t *testing.T, dir string) (triage.AgentManifest, triage.AgentDecisionPackage) {
	t.Helper()
	manifest, err := triage.ReadAgentManifest(dir)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "decision.json"))
	if err != nil {
		t.Fatalf("read decision: %v", err)
	}
	pkg, err := triage.DecodeAgentDecisionPackageJSON(data)
	if err != nil {
		t.Fatalf("decode decision: %v", err)
	}
	return manifest, pkg
}

func agentTestSetRef(manifest *triage.AgentManifest, rel string, data []byte) {
	sha, size := agentTestSHA(string(data)), int64(len(data))
	found := false
	for i := range manifest.Artifacts {
		if manifest.Artifacts[i].Path == rel {
			manifest.Artifacts[i].SHA256 = sha
			manifest.Artifacts[i].Size = size
			found = true
		}
	}
	for _, role := range []*triage.AgentRoleManifest{manifest.Investigator, manifest.Blind, manifest.Challenge} {
		if role == nil {
			continue
		}
		if role.Observations.Path == rel {
			role.Observations.SHA256 = sha
			role.Observations.Size = size
			found = true
		}
		if role.Assessment != nil && role.Assessment.Path == rel {
			role.Assessment.SHA256 = sha
			role.Assessment.Size = size
			found = true
		}
	}
	for _, ref := range []*triage.AgentArtifactRef{manifest.Reveal, manifest.Review, manifest.Verification, manifest.Resolution} {
		if ref != nil && ref.Path == rel {
			ref.SHA256 = sha
			ref.Size = size
			found = true
		}
	}
	if !found {
		panic("artifact ref not found: " + rel)
	}
}

func agentTestPersist(t *testing.T, dir string, manifest triage.AgentManifest, pkg triage.AgentDecisionPackage) {
	t.Helper()
	manifest.Hash = triage.CanonicalAgentManifestHash(manifest)
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(dir, triage.AgentManifestFileName), data, 0o644); err != nil {
		t.Fatal(err)
	}
	event := triage.AgentDecisionAuditEvent(pkg, manifest, time.Unix(1700000000, 0).UTC())
	eventBytes, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	auditDir := filepath.Join(dir, "audit")
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(auditDir, "events.jsonl"), append(eventBytes, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func agentTestWriteArtifact(t *testing.T, dir string, manifest *triage.AgentManifest, rel string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, rel), data, 0o644); err != nil {
		t.Fatal(err)
	}
	agentTestSetRef(manifest, rel, data)
}

func agentTestMutateTranscripts(t *testing.T, dir string, mutate func(*triage.AgentTranscriptsDocument, *triage.AgentManifest)) {
	t.Helper()
	manifest, pkg := agentTestLoad(t, dir)
	data, err := os.ReadFile(filepath.Join(dir, triage.AgentTranscriptsFileName))
	if err != nil {
		t.Fatal(err)
	}
	var doc triage.AgentTranscriptsDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	mutate(&doc, &manifest)
	doc.Hash = triage.CanonicalAgentTranscriptsHash(doc)
	data, err = json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	agentTestWriteArtifact(t, dir, &manifest, triage.AgentTranscriptsFileName, data)
	agentTestPersist(t, dir, manifest, pkg)
}

func agentTestMutateObservationArchive(t *testing.T, dir, rel string, mutate func(*triage.ObservationArchive)) {
	t.Helper()
	manifest, pkg := agentTestLoad(t, dir)
	data, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	var archive triage.ObservationArchive
	if err := json.Unmarshal(data, &archive); err != nil {
		t.Fatal(err)
	}
	mutate(&archive)
	data, err = json.MarshalIndent(archive, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	agentTestWriteArtifact(t, dir, &manifest, rel, data)
	agentTestPersist(t, dir, manifest, pkg)
}

func agentTestMutateResolution(t *testing.T, dir string, mutate func(*triage.FinalResolution)) {
	t.Helper()
	manifest, pkg := agentTestLoad(t, dir)
	resData, err := os.ReadFile(filepath.Join(dir, triage.AgentResolutionFileName))
	if err != nil {
		t.Fatal(err)
	}
	var resolution triage.FinalResolution
	if err := json.Unmarshal(resData, &resolution); err != nil {
		t.Fatal(err)
	}
	mutate(&resolution)
	if err := resolution.Validate(); err != nil {
		t.Fatalf("mutated resolution is invalid: %v", err)
	}
	resData, err = json.MarshalIndent(resolution, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	resData = append(resData, '\n')
	agentTestWriteArtifact(t, dir, &manifest, triage.AgentResolutionFileName, resData)
	pkg.Resolution = resolution
	manifest.FinalResolutionHash = triage.CanonicalAgentFinalResolutionHash(resolution)
	decisionData, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	decisionData = append(decisionData, '\n')
	if err := os.WriteFile(filepath.Join(dir, "decision.json"), decisionData, 0o644); err != nil {
		t.Fatal(err)
	}
	agentTestPersist(t, dir, manifest, pkg)
}

func agentTestMutateReview(t *testing.T, dir string, mutate func(*triage.AdversarialReview)) {
	t.Helper()
	manifest, pkg := agentTestLoad(t, dir)
	data, err := os.ReadFile(filepath.Join(dir, triage.AgentReviewFileName))
	if err != nil {
		t.Fatal(err)
	}
	var review triage.AdversarialReview
	if err := json.Unmarshal(data, &review); err != nil {
		t.Fatal(err)
	}
	mutate(&review)
	if err := review.Validate(); err != nil {
		t.Fatalf("mutated review is invalid: %v", err)
	}
	data, err = json.MarshalIndent(review, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	agentTestWriteArtifact(t, dir, &manifest, triage.AgentReviewFileName, data)
	reviewHash := triage.CanonicalAdversarialReviewHash(review)
	manifest.AdversarialReviewHash = reviewHash
	if manifest.Challenge != nil {
		manifest.Challenge.ReviewHash = reviewHash
	}
	pkg.Resolution.AdversarialReviewHash = reviewHash
	resData, err := json.MarshalIndent(pkg.Resolution, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	resData = append(resData, '\n')
	agentTestWriteArtifact(t, dir, &manifest, triage.AgentResolutionFileName, resData)
	manifest.FinalResolutionHash = triage.CanonicalAgentFinalResolutionHash(pkg.Resolution)
	decisionData, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	decisionData = append(decisionData, '\n')
	if err := os.WriteFile(filepath.Join(dir, "decision.json"), decisionData, 0o644); err != nil {
		t.Fatal(err)
	}
	agentTestPersist(t, dir, manifest, pkg)
}

func agentTestReplay(t *testing.T, f *agentFixture) (triage.AgentReplayReport, error) {
	t.Helper()
	return triage.PrepareAgentReplay(context.Background(), f.dir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true},
	})
}

type snapshotAssertingVerifier struct {
	t    *testing.T
	want triage.SnapshotManifest
}

func (v snapshotAssertingVerifier) VerifyClaims(ctx context.Context, req triage.ClaimVerificationRequest) (triage.VerificationReport, error) {
	v.t.Helper()
	if req.Snapshot.ContentHash != v.want.ContentHash || req.Snapshot.FindingID != v.want.FindingID ||
		req.Snapshot.InputHash != v.want.InputHash || len(req.Snapshot.Files) != len(v.want.Files) {
		v.t.Fatalf("replay verifier request snapshot = %+v, want %+v", req.Snapshot, v.want)
	}
	return (verify.AssessmentVerifier{Offline: true}).VerifyClaims(ctx, req)
}

func TestAgentReplayPassesDecodedSnapshotToVerifier(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	if _, err := triage.PrepareAgentReplay(context.Background(), f.dir, triage.AgentReplayOptions{
		Verifier: snapshotAssertingVerifier{t: t, want: f.snapshot},
	}); err != nil {
		t.Fatalf("source-backed replay: %v", err)
	}
}

func TestAgentReplayTamperRejected(t *testing.T) {
	cases := []struct {
		name   string
		want   string
		mutate func(t *testing.T, f *agentFixture)
	}{
		{
			name: "reviewer payload final content",
			want: "challenge review artifact does not reproduce",
			mutate: func(t *testing.T, f *agentFixture) {
				agentTestMutateTranscripts(t, f.dir, func(doc *triage.AgentTranscriptsDocument, manifest *triage.AgentManifest) {
					for i := range doc.Sessions {
						s := &doc.Sessions[i]
						if s.Phase != triage.SessionPhaseChallengeReview {
							continue
						}
						var draft map[string]any
						if err := json.Unmarshal([]byte(s.FinalContent), &draft); err != nil {
							t.Fatal(err)
						}
						attempts, _ := draft["disconfirmation_attempts"].([]any)
						if len(attempts) == 0 {
							t.Fatal("fixture challenge has no disconfirmation attempt")
						}
						attempts[0].(map[string]any)["description"] = "tampered reviewer payload"
						tampered, err := json.Marshal(draft)
						if err != nil {
							t.Fatal(err)
						}
						s.FinalContent = string(tampered)
						s.FinalHash = agentTestSHA(string(tampered))
						s.ResponseHash = s.FinalHash
						manifest.Challenge.FinalHash = s.FinalHash
						manifest.Challenge.ResponseHash = s.ResponseHash
					}
				})
			},
		},
		{
			name: "quote span",
			want: "verification drift",
			mutate: func(t *testing.T, f *agentFixture) {
				agentTestMutateObservationArchive(t, f.dir, triage.AgentInvestigatorObsFileName, func(a *triage.ObservationArchive) {
					if len(a.SourceSpans) == 0 {
						t.Fatal("fixture archive has no source span")
					}
					a.SourceSpans[0].StartLine = 2
					a.SourceSpans[0].EndLine = 2
					a.SourceSpans[0].Text = "func main() {}\n"
					a.SourceSpans[0].SHA256 = agentTestSHA(a.SourceSpans[0].Text)
				})
			},
		},
		{
			name: "phase boundary",
			want: "role/phase",
			mutate: func(t *testing.T, f *agentFixture) {
				agentTestMutateTranscripts(t, f.dir, func(doc *triage.AgentTranscriptsDocument, _ *triage.AgentManifest) {
					for i := range doc.Sessions {
						if doc.Sessions[i].Phase == triage.SessionPhaseChallengeReview {
							doc.Sessions[i].Phase = triage.SessionPhaseBlindReview
							doc.Sessions[i].Provenance.Phase = triage.SessionPhaseBlindReview
						}
					}
				})
			},
		},
		{
			name: "model metadata and family",
			want: "model provenance does not match",
			mutate: func(t *testing.T, f *agentFixture) {
				agentTestMutateTranscripts(t, f.dir, func(doc *triage.AgentTranscriptsDocument, _ *triage.AgentManifest) {
					for i := range doc.Sessions {
						if doc.Sessions[i].SessionID == agentTestInvestID {
							doc.Sessions[i].Provenance.RequestedModel = "tampered-model"
							doc.Sessions[i].Provenance.ReturnedModel = "tampered-model"
							doc.Sessions[i].Provenance.DeclaredFamily = "tampered-family"
						}
					}
				})
			},
		},
		{
			name: "candidate assessment hash",
			want: "does not match the manifest",
			mutate: func(t *testing.T, f *agentFixture) {
				agentTestMutateResolution(t, f.dir, func(r *triage.FinalResolution) {
					r.InvestigatorAssessmentHash = strings.Repeat("a", 64)
				})
			},
		},
		{
			name: "blind assessment hash",
			want: "does not match the manifest",
			mutate: func(t *testing.T, f *agentFixture) {
				agentTestMutateResolution(t, f.dir, func(r *triage.FinalResolution) {
					r.BlindAssessmentHash = strings.Repeat("b", 64)
				})
			},
		},
		{
			name: "review hash",
			want: "does not match the manifest",
			mutate: func(t *testing.T, f *agentFixture) {
				agentTestMutateResolution(t, f.dir, func(r *triage.FinalResolution) {
					r.AdversarialReviewHash = strings.Repeat("c", 64)
				})
			},
		},
		{
			name: "role-local observation foreign owner",
			want: "belongs to session",
			mutate: func(t *testing.T, f *agentFixture) {
				agentTestMutateObservationArchive(t, f.dir, triage.AgentInvestigatorObsFileName, func(a *triage.ObservationArchive) {
					if len(a.Observations) == 0 {
						t.Fatal("fixture archive has no observations")
					}
					a.Observations[0].SessionID = agentTestBlindID
					a.Observations[0].Role = triage.VerificationRoleBlindReviewer
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAgentFixture(t, triage.DecisionModeAgentAuto)
			writeAgentFixture(t, f)
			tc.mutate(t, f)
			if _, err := agentTestReplay(t, f); err == nil {
				t.Fatal("tampered run replayed successfully")
			} else if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("tamper rejected for %q, want reason containing %q", err, tc.want)
			}
		})
	}
}

func TestAgentReplayRejectsReviewBlindBinding(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	agentTestMutateReview(t, f.dir, func(r *triage.AdversarialReview) {
		r.BlindAssessmentHash = strings.Repeat("d", 64)
	})
	if _, err := agentTestReplay(t, f); err == nil {
		t.Fatal("review with a foreign blind hash replayed successfully")
	} else if !strings.Contains(err.Error(), "adversarial review blind hash does not match") {
		t.Fatalf("review binding tamper rejected for %q", err)
	}
}

func TestAgentReplayRejectsBlindSealTamper(t *testing.T) {
	cases := []struct {
		name   string
		want   string
		mutate func(t *testing.T, f *agentFixture, s *triage.AgentTranscript, m *triage.AgentManifest)
	}{
		{
			name: "blind system prompt",
			want: "code-owned blind instruction",
			mutate: func(t *testing.T, f *agentFixture, s *triage.AgentTranscript, m *triage.AgentManifest) {
				s.SystemPrompt = "tampered blind instruction"
				s.PromptInput.System = s.SystemPrompt
				s.PromptInput.PromptHash = triage.PromptHash(s.PromptInput.System, s.PromptInput.Messages)
				s.PromptHash = s.PromptInput.PromptHash
				m.Blind.PromptHash = s.PromptHash
				m.Blind.PromptInputHash = s.PromptInput.PromptHash
			},
		},
		{
			name: "blind final content",
			want: "sealed blind final content",
			mutate: func(t *testing.T, f *agentFixture, s *triage.AgentTranscript, m *triage.AgentManifest) {
				changed := f.blind
				changed.Summary = "tampered sealed blind assessment"
				final := string(agentTestJSON(t, changed))
				s.FinalContent = final
				s.FinalHash = triage.ContentHash(final)
				s.ResponseHash = s.FinalHash
				m.Blind.FinalHash = s.FinalHash
				m.Blind.ResponseHash = s.ResponseHash
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAgentFixture(t, triage.DecisionModeAgentAuto)
			writeAgentFixture(t, f)
			agentTestMutateTranscripts(t, f.dir, func(doc *triage.AgentTranscriptsDocument, manifest *triage.AgentManifest) {
				for i := range doc.Sessions {
					if doc.Sessions[i].SessionID == agentTestBlindID {
						tc.mutate(t, f, &doc.Sessions[i], manifest)
					}
				}
			})
			if _, err := agentTestReplay(t, f); err == nil {
				t.Fatal("tampered blind seal replayed successfully")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("blind tamper rejected for %q, want reason containing %q", err, tc.want)
			}
		})
	}
}

func TestAgentReplayRejectsChallengeDisconfirmationTamper(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	agentTestMutateObservationArchive(t, f.dir, triage.AgentChallengeRevObsFileName, func(a *triage.ObservationArchive) {
		if len(a.Observations) == 0 {
			t.Fatal("fixture challenge archive has no observation")
		}
		a.Observations[0].Status = string(triage.ToolStatusError)
	})
	if _, err := agentTestReplay(t, f); err == nil {
		t.Fatal("challenge with a failed disconfirmation observation replayed successfully")
	} else if !strings.Contains(err.Error(), "challenge") {
		t.Fatalf("challenge disconfirmation tamper rejected for %q", err)
	}
}

func TestAgentReplayRejectsSnapshotDocumentTamper(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	path := filepath.Join(f.dir, "snapshot.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot triage.SnapshotManifest
	if err := json.Unmarshal(data, &snapshot); err != nil {
		t.Fatal(err)
	}
	snapshot.ResolvedRevision = "tampered-revision-with-the-same-content-hash"
	data, err = json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := agentTestReplay(t, f); err == nil ||
		!strings.Contains(err.Error(), "snapshot_document_hash") {
		t.Fatalf("snapshot document tamper error = %v", err)
	}
}

func TestAgentReplayRejectsSymlinkedProvenance(t *testing.T) {
	for _, rel := range []string{"decision.json", triage.AgentManifestFileName, "input.json", "snapshot.json", triage.AgentTranscriptsFileName, filepath.Join("audit", "events.jsonl")} {
		t.Run(rel, func(t *testing.T) {
			f := newAgentFixture(t, triage.DecisionModeAgentAuto)
			writeAgentFixture(t, f)
			path := filepath.Join(f.dir, rel)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(t.TempDir(), "copy.json")
			if err := os.WriteFile(outside, data, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, path); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			if _, err := agentTestReplay(t, f); err == nil ||
				!strings.Contains(err.Error(), "symlink") {
				t.Fatalf("symlinked %s error = %v", rel, err)
			}
		})
	}
}

func TestAgentReplayRejectsSymlinkedAuditParent(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	auditDir := filepath.Join(f.dir, "audit")
	outside := filepath.Join(t.TempDir(), "audit")
	if err := os.Rename(auditDir, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, auditDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := agentTestReplay(t, f); err == nil ||
		!strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked audit parent error = %v", err)
	}
}

func TestAgentManifestRejectsTrailingJSON(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	path := filepath.Join(f.dir, triage.AgentManifestFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, []byte("\n{\"trailing\":true}\n")...)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := triage.ReadAgentManifest(f.dir); err == nil ||
		!strings.Contains(err.Error(), "trailing data") {
		t.Fatalf("trailing manifest JSON error = %v", err)
	}
}

func TestAgentReplayMissingReferencedArtifact(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	if err := os.Remove(filepath.Join(f.dir, triage.AgentBlindAssessmentFileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := agentTestReplay(t, f); err == nil {
		t.Fatal("replay succeeded with a missing referenced artifact")
	}
}

func TestAgentReplayShadowCreatesNoAction(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeShadow)
	writeAgentFixture(t, f)
	if f.resolution.Authorized {
		t.Fatal("shadow fixture resolution is authorized")
	}
	rep, err := agentTestReplay(t, f)
	if err != nil {
		t.Fatalf("shadow replay: %v", err)
	}
	if rep.RecordedAuthorized {
		t.Fatal("shadow replay records authorization")
	}
	if rep.AuthorizationCreated || rep.ExecutableActionCreated || rep.HumanDecisionCreated {
		t.Fatal("shadow replay created authority or an action")
	}
	out := t.TempDir()
	art, err := triage.WriteAgentReplay(context.Background(), out, rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"decision.json", "decision.md", "human-decisions", "environment-assertions"} {
		if _, err := os.Stat(filepath.Join(art.RootDir, forbidden)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("shadow replay wrote %s", forbidden)
		}
	}
}

func TestHistoricalAgentAuthority(t *testing.T) {
	f := newAgentFixture(t, triage.DecisionModeAgentAuto)
	writeAgentFixture(t, f)
	_, err := triage.PrepareReplay(context.Background(), f.dir)
	if !errors.Is(err, triage.ErrAgentReplayRequired) {
		t.Fatalf("legacy replay v5 error = %v, want ErrAgentReplayRequired", err)
	}
	before, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := triage.PrepareAgentReplay(context.Background(), f.dir, triage.AgentReplayOptions{
		Verifier: verify.AssessmentVerifier{Offline: true},
	}); err != nil {
		t.Fatalf("agent replay after legacy refusal: %v", err)
	}
	after, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) {
		t.Fatal("replay modified the source run directory")
	}
}

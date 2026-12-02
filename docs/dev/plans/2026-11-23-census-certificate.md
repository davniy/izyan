# Rooted Census Certificates and Portable Replay Implementation Plan

**Goal:** Turn the existing rooted build attestation into a two-pass, source-free evidence path that can check both census variants and measure the exact launcher obligations for Gitleaks `GO-2025-3563`.

**Architecture:** The provisioned worker retains the private selection from pass one, derives and signs an unpruned fact inventory in pass two, and returns a bounded certificate. An untrusted producer chooses openings and proof steps. `internal/rootedproof` verifies them and derives the scoped result; triage alone admits that result into the existing prerequisite, answer, recommendation, and resolution path. Publication and offline replay both rederive the result.

**Tech stack:** Go 1.25+, existing Go parsing/type-analysis and module verification primitives, canonical JSON, SHA-256, Ed25519, the private Unix socket, `go test`, and `tools/triage-test-lanes`.

**Spec:** `agent://ReplayCertificateDesign`, steps **3–5**; frozen wire contract: `docs/dev/specs/rooted-attestation-wire.md`. Steps 1–2 in `docs/dev/plans/2026-11-22-rooted-attestation.md` are the baseline, not work to repeat.

## Global Constraints

- **One reservation, two passes, at most eight executed calls, 60 seconds, 256 KiB returned.** This lane needs one build call and at most one census call. Both run under the original deadline and remaining reservation. Apply **120 KiB typed / 128 KiB complete envelope** limits per response; charge each accepted canonical envelope in full, including signatures, proof steps and openings. No truncation, second selection, extra batch, or off-budget proof sidecar.
- The worker may read pinned source privately. Portable bytes contain only allowlisted typed data, relative identities, spans, digests, references and reviewed decision material. No source bodies or excerpts, `.mod` bodies, ZIPs, stdlib bodies, `go list` output, recipe bodies, raw command, raw role artifacts, host paths or credentials. Optional audit witnesses are not needed by replay.
- Preserve acquisition v1–v4, historical operation/launcher receipts, decision v4 historical handling, and live decision v5/v6/v7 readers and writers. Use rooted acquisition v5/archive v3 under a distinct **two-pass policy**; keep the existing `rooted-build-acquisition.v1` pass-one policy readable. Use reserved `decision-package.v8` / `agent-manifest.v2` for portable publication. Do not make v5 a valid legacy `EvidenceAcquisition`.
- **Fail closed.** Known missing capability, interruption, unsupported analysis and limits produce exact typed gaps. Bad signature, bad commitment, forged step, input drift against a claimed measurement, or foreign/missing provenance for a claimed success is an integrity error. Neither outcome selects a legacy fallback. Disable new production independently of reading valid historical and portable artifacts.
- The gate is conditional on separately provisioned case/review authority, measurement trust, and sound normalization that fits the frozen schemas and budget. **Pipeline acceptance is not Gitleaks closure.** A real pass-two result naming the remaining obligations may pass the pipeline gate; it does not earn a negative. A skipped fixture, unattempted pass two, or generic “census unavailable” does not pass the linked-coverage gate.

## Review Focus

| Risk | Owning acceptance test |
|---|---|
| A producer chooses its scope, signer, facts or producing call | Tasks 1, 3, 5: foreign or fully rehashed substitutions fail; socket cannot sign arbitrary inputs |
| A deleted edge, selected file, callback, writer or route yields a false negative | Tasks 2–4: complete buckets, source mutations, alternate routes to the same site, exact-code summary effects |
| The wire cannot represent a necessary fact or fit the complete frontier | Tasks 2–4, 8: executable controls and measured preflight; exact residual rather than a weakened rule |
| Defaults evidence is reused for HTTP-enabled arguments or deployment | Tasks 4, 5, 8: distinct profile, authority, command and request; no positive or action from a launch route |
| A partial commit or replay omission changes the result | Tasks 5–7: late cancellation, absent proof, missing role input, fully rehashed publication tamper |
| The new reader changes historical behavior | Tasks 5, 7, 8: separate version dispatch and existing Caddy, Headscale, Echo and Gitleaks controls |

### Task 1: Authenticate the pass-two request, signed facts and complete openings

**Depends on:** Existing steps 1–2.  
**Files:** Create `internal/rootedproof/census_verify.go`, `internal/rootedproof/census_verify_test.go`; modify `internal/rootedproof/trust.go` and `docs/dev/specs/rooted-attestation-wire.md`.

**Interfaces:**
- Consumes: `CensusRequest`, `CensusCertificate`, `CensusFactStatement`, `CallIdentity`, `VerifiedBuild`, `TrustPolicy`, `DecodeCensusRequest`, `DecodeCensusCertificate`, `CommitEventBucket`, `VerifyEventBucket`.
- Produces: `CensusRequestDigest(CensusRequest) (string, error)`, `CensusFactSigningInput(CensusFactStatement) ([]byte, error)`, and `VerifyCensusFacts(expected CensusRequest, call CallIdentity, build VerifiedBuild, policy TrustPolicy, envelope []byte) (VerifiedCensusFacts, error)`. `VerifiedCensusFacts` is opaque; it exposes authenticated inventory and buckets, **not** admitted findings or an outcome.

- [ ] **Step 1:** Add `TestRootedCensusFactsTrust` and `TestRootedCensusFactsOpenings`. Use independently signed fixtures for both variants. Reject build-only keys, wrong epoch/rules, wrong variant/attempt/session/tool/call, mismatched pass-one request/statement/envelope, cross-build selected-file facts, a changed event, a partial bucket, an uncommitted bucket and an invalid supplied Merkle path. Recompute all unsigned hashes in substitution cases.
- [ ] **Step 2:** Run `go test ./internal/rootedproof -run '^TestRootedCensusFacts' -count=1` → **FAIL** before implementation.
- [ ] **Step 3:** Use the existing `DomainCensusRequest`, `DomainCensusFacts` and `DomainCensusProof` labels and canonical encoding. Check the full expected request, exact producing `CallIdentity`, independently verified **complete** build, matching build digests and epoch, `StatementKindCensus` key authorization, and accepted rule version. Verify every supplied bucket against the signed `(table,root,count)` before exposing any events. Reject contradictory or ambiguous package/file/owner identities, including contradictions with any exact pass-one lookup. The v1 census file set is a signed selection binding, **not** a new pass-one inclusion proof; the worker must verify the full join privately in Task 3.
- [ ] **Step 4:** Run the focused command → **PASS**. Verify detached results cannot mutate the authenticated inventory; no filesystem, toolchain, or triage imports enter the verifier.

**Acceptance:** Proof bytes cannot appoint a signer, rescope an observation, or pass a selected subset off as a complete event bucket.

### Task 2: Check route closure and derive both census results

**Depends on:** Task 1.  
**Files:** Create `internal/rootedproof/census_rules.go`, `internal/rootedproof/census_rules_test.go`; document rule semantics in `docs/dev/specs/rooted-attestation-wire.md`.

**Interfaces:**
- Consumes: `VerifiedCensusFacts`, the expected `BuildRequest`/`CensusRequest`, authenticated `EventRow` values and untrusted `CensusProof`.
- Produces: `CheckCensus(ctx context.Context, build BuildRequest, request CensusRequest, facts VerifiedCensusFacts) (CensusResult, error)`. `CensusResult` carries derived status, coverage, exact selector/site outcomes and scoped residuals. Exact-code summary descriptors, if used, are installed verifier data for the accepted rule version, never supplied by a certificate.

- [ ] **Step 1:** Add `TestRootedCensusRulesOperation`, `TestRootedCensusRulesLauncher`, `TestRootedCensusRulesTransfer`, and `TestRootedCensusRulesOmission`. Include closed `NO_INVOCATION_ROUTE`, `COMPLETE_EMPTY`, and `ALL_DISABLED` controls, as well as ignored-result invocation, an enabled route to a shared site, a second site, inverted polarity, forged initialization/writes, unknown aliases, unresolved callback, effect truncation, recursion and `go`/`defer` tests.
- [ ] **Step 2:** Run `go test ./internal/rootedproof -run '^TestRootedCensusRules' -count=1` → **FAIL** before implementation.
- [ ] **Step 3:** Define the checked obligation set from signed roots and events, not from `Proof.Steps`. Release roots include one exact `main`; library roots include the admitted exported functions and methods of the API root; both include selected initialization. Check root-to-unit joins and every feasible edge, call target, return, callback and schedule. Check proof-row references against that set. Use a bounded monotone analysis: exact typed constants and provenance when they agree, unknown otherwise; joins include every incoming context, cycles cannot prove themselves absent, and an unresolved effect invalidates affected values. Unknown interference never supplies a default. A cut must match an authenticated branch event and its **consumed** value, with checked polarity, reaching writes, argument slots, alias/escape invalidations and exact profile. `invalidated_value` cannot justify a cut merely because the spelling is legal on the wire.
- [ ] **Step 4:** Keep site inventory separate from feasible routes. A cut cannot erase an inventoried launcher. `COMPLETE_EMPTY` requires zero sites and closed coverage; `ALL_DISABLED` requires checked infeasibility on every route to every site. Possible invocation defeats operation absence; distinguish possible/unknown from a checked enabled launcher route. A summary can replace body expansion only when the installed descriptor matches exact selected code and dependencies and the kernel applies its complete callback, return, write, escape and subject-entry effects. No package-level “irrelevant” rule. A forged step or partial bucket fails integrity. An unopened required whole bucket can only yield an exact open proof obligation. Recompute and compare residuals; unsigned residual rows never establish coverage.
- [ ] **Step 5:** Run the focused command → **PASS**. Add a contract test that forces the normalizer and checker to agree about initialization order, formal destinations, ambiguous identities and a branch with effects on different paths. If v1 cannot encode a required distinction (for example an intermediate control point, call return, or field/alias transfer), emit the matching unsupported residual. Do not overload `UnitID`, manufacture a signed constant for an unencoded predicate, or silently extend the frozen schema.

**Acceptance:** The same kernel earns all three small closed controls and rejects or leaves open their adversarial counterparts. It neither trusts a stored verdict nor performs source analysis.

### Task 3: Produce both census variants from the worker’s retained selection

**Depends on:** Tasks 1–2 for the signed-fact and proof contract.  
**Files:** Modify `internal/evidencetools/rooted_build_attestation.go`, `rooted_build_inputs.go`, `rootedtest/rootedtest.go`, and `cmd/izyan-rooted-measure/main.go`; create `internal/evidencetools/rooted_census_certificate.go`, `internal/goanalysis/rooted_census_facts.go` and their tests; extend `cmd/izyan-rooted-measure/main_test.go`.

**Interfaces:**
- Consumes: `RootedBuildWorkerConfig`, `RootedBuildWorker.MeasureRootedBuild`, its admitted package/module streams and measured rows, `rootedReadPinnedFile`, `RootedCommandRunner`, and Tasks 1–2.
- Produces: `RootedCensusMeasurementClient.MeasureRootedCensus(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error)` on the socket and in-process clients; one worker-private retained selection; one source-backed normalizer used by both variants. Existing build-only callers remain build-only.

- [ ] **Step 1:** Add `TestRootedCensusWorker`, `TestRootedCensusWorkerMutation` and `TestRootedCensusWorkerSocket`. Positive controls use the real worker and signer. Test no prior selection, gap selection, replayed or foreign batch, mutation after pass one, deadline/byte refusal and scratch cleanup. Inject an invocation, different receiver, extra selected file, callback, alias writer, second launcher and ungated route to the same site into independently re-pinned fixture source.
- [ ] **Step 2:** Run `go test ./internal/goanalysis ./internal/evidencetools ./cmd/izyan-rooted-measure -run '^TestRootedCensus' -count=1` → **FAIL** before implementation.
- [ ] **Step 3:** Retain private, immutable selection data only after a complete pass-one envelope is built: exact request/envelope/statement identities, admitted imports and selected files and their pinned read identities. Retain checked bytes or recheck them against the retained rows; **do not rerun `runLists`** or let `go/packages` discover a replacement graph. Bind the pass-two frame to the worker’s independently provisioned case, planned variant/batch, attempt and saved pass-one identity. No sign-bytes/table endpoint, caller source, paths, env or argv. Consume the snapshot once; expire it at the attempt deadline, on shutdown, and after completion/refusal. Count exactly two `go list` subprocesses total in the worker test.
- [ ] **Step 4:** Type-check the exact measured files in the pinned target/language environment with an importer over the admitted closure. Reuse declaration, root and call-binding primitives from `internal/goanalysis/operation_census.go` and `launcher_census_graph.go` where applicable, not the legacy capped source bundle or its completed verdict. Account for package variable initialization and `init` order, selected API/main entries, receiver and function values, return continuations, callbacks, scheduling and all relevant writes/escapes. Unsupported native/reflection/plugin/generated/dispatch/alias semantics become signed unsupported events when representable. Reject any selected-row drift. Never omit an added obligation from a successfully measured graph.
- [ ] **Step 5:** Sign only the canonical `CensusFactStatement` from those inputs, under a separately authorized `census-facts` epoch/key scope. Construct openings/proof after that boundary; producer optimizations do not change signed facts. Bound parser/type/normalization work, private memory, bytes, scratch and proof construction under the original deadline. If there is no sound, representable signed inventory or it cannot fit, return a fixed typed refusal; v1 has no signed census-gap body, so do not fabricate an empty signed inventory. If a sound partial proof fits, retain authenticated obligations with exact derived gaps. Update `rootedtest.Authority` to explicitly authorize census facts in census tests; a proof-rule entry alone is insufficient.
- [ ] **Step 6:** Rerun the focused command → **PASS**. Mutations must add a measured obligation or yield a specific gap. In either case, an untrusted producer cannot remove the changed obligation and regain a blocker.

**Acceptance:** Both variants are produced end to end from source under the same retained pass-one selection. No source is returned, no inventory is repeated, and no code path signs producer-supplied facts.

### Task 4: Model linked stdlib and Cobra/pflag; separate the enabled profile

**Depends on:** Tasks 2–3.  
**Files:** Modify `internal/goanalysis/rooted_census_facts.go`; create `internal/goanalysis/rooted_census_framework.go` and `rooted_census_framework_test.go`; add rooted-only profile handling in `internal/productb/triage/rooted_acquisition_pins.go` and tests alongside `launcher_authority_test.go`. Keep the historical `deriveLauncherCensusCohort` source-default refusal for argument selection.

**Interfaces:**
- Consumes: the measured stdlib file set, effective module identities for `github.com/spf13/cobra@v1.9.1` and `github.com/spf13/pflag@v1.0.6`, `ParseLauncherAuthority`, `CanonicalLauncherAuthorityConfigurationHash`, `RootedCensusBatch`, `rootedproof.LauncherCommandDigest`.
- Produces: generic typed framework transfers from authenticated bodies or independently approved exact-code summaries; two disjoint rooted launcher configurations. Case-specific symbols and argument choices live in reviewed fixture/policy material, not analyzer conditions.

- [ ] **Step 1:** Add `TestRootedCensusFrameworkDispatch`, `TestRootedCensusFrameworkFlagIdentity` and `TestRootedCensusLauncherArgumentProfile`. Test a second flag set with the same flag name, shadowing and shared flag identity on merge, `.Set` through an alias, late callback mutation, unknown normalization/argument parsing, alternate subcommand, direct or scheduled alternate launcher, exact code/version drift and default/argument proof exchange. Run `go test ./internal/goanalysis ./internal/productb/triage -run '^TestRootedCensus(Framework|LauncherArgumentProfile)' -count=1` → **FAIL** before implementation.
- [ ] **Step 2:** Verify the selected `net/http` declarations for all eight reviewed launcher rows (package functions and `*Server` methods) plus linked wrappers, initializers and callback edges, including `net/http/pprof` registration. Registration does not start a listener. Include alternate linked paths that do not pass through diagnostics. Use the pinned stdlib distribution and selected file digests, not host `GOROOT`, Go version alone or the advisory's affected range. An exact summary must carry downstream catalogue reach and callback/effect obligations, not just say “stdlib.”
- [ ] **Step 3:** Measure Cobra `AddCommand`, `Execute`/`ExecuteC`, command selection, flag merge/parse, registered initializers/finalizers and persistent/local pre/run/post hooks, including error/early-return routes. Measure pflag registration and `String`/`StringVar`, backing `Value`, `GetString`, `AddFlagSet`, and `Set`/parse writes; resolve alias, normalization, shadowing and precedence on the actual objects. For the pinned Gitleaks fixture, trace `main → cmd.Execute → rootCmd.Execute`, then registered `Run` callbacks for git, directory, stdin and legacy detect/protect through `initDiagnostics`. Check version/help and other routes rather than treating them as implicitly excluded. Trace both diagnostics values to `NewDiagnosticsManager`, its actual returned manager and `Enabled` field to `StartDiagnostics` and the scheduled call in `StartHttpHandler`. Account for configuration/env/runtime precedence or prove it does not write the tracked objects. Empty declarations alone are not a cut.
- [ ] **Step 4:** Give `SOURCE_ARGUMENT_SELECTION` independent reviewed policy, profile digest, worker provisioning and complete private ordered argv, including argv[0]. The legacy `LauncherAuthorityArgumentSelection.Command` is argv **after** the binary; do not hash it as a complete command or archive the legacy argument-bearing blob. Use a closed, independently reviewed **digest-only argument authority** for v8 with the same scope/catalogue/requirements joins, exact command digest, and typed HTTP-mode/directory policy. Keep `BuildRequest.Configuration` at mode + full configuration digest; bind `command_digest` in `CensusRequest.Launcher.Configuration`, as the Go v1 types require. The worker verifies private argv against the pin and measures parser writes and the consumed HTTP mode. Nonrepresentable command/precedence/flow stays explicitly open; it never borrows the default certificate. An enabled route is only source-profile evidence against all-disabled, not observed execution, affected shipped stdlib, deployment topology, or exploitability.
- [ ] **Step 5:** Rerun the focused command → **PASS**. Record which exact selected boundaries were expanded or summarized and which remain unsupported. If an exact summary requires effects or transfers v1 cannot represent, report that boundary; do not whitelist the package, weaken negative criteria or silently add a rule version.

**Acceptance:** The model tests distinguish same-named flags from the same flag object, measure callback dispatch and alternate routes, and reject all cross-profile reuse. The pinned fixture is eligible for a blocker only if every linked obligation and consumed guard closes.

### Task 5: Qualify and commit pass two in the v5 acquisition and shared reducer

**Depends on:** Tasks 1–4; core lifecycle tests can use the real small controls from Task 3.  
**Files:** Modify `internal/productb/triage/acquisition_v5.go`, `rooted_acquisition_pins.go`, `rooted_acquisition_versions.go`, `prerequisites_v7.go`, `triage_answer_v7.go`; create `rooted_census_witness.go` in the same package. Extend `acquisition_v5_test.go`, `rooted_acquisition_versions_test.go` and add `rooted_census_witness_test.go`.

**Interfaces:**
- Consumes: `PrepareRootedCasePins`, `RootedCensusBatch`, `RootedBuildSelectionReference`, `BuildRootedBuildWitness`, `FindingBudget`, `AcquisitionCall`, `ReachabilityObservationRef`, Tasks 1–4.
- Produces: `PrepareRootedCensusRequest(pins RootedCasePins, build rootedproof.VerifiedBuild) (rootedproof.CensusRequest, error)`, `AcquireRootedEvidence` and `RederiveRootedEvidence` on `RootedAcquisitionRecord` / `RootedAcquisitionArchive`. Only the qualifier/rederiver can create the in-memory admission consumed by the reducer.

- [ ] **Step 1:** Add `TestRootedCensusAcquisitionAtomic`, `TestRootedCensusAcquisitionBounds`, `TestRootedCensusAcquisitionReplay` and `TestRootedCensusWitnessReducer`. Cover empty allowance, exact fit and one byte over, pass-one gap, missing worker capability, deadline at pass-two commit, failed/foreign calls, dropped branch, swapped envelope, duplicate/extra archive rows, rehashed tamper and serialized blocker without admission. Run `go test ./internal/productb/triage -run '^TestRooted(CensusAcquisition|CensusWitnessReducer|VersionDispatch)' -count=1` → **FAIL** before integration.
- [ ] **Step 2:** Derive the census request from independently pinned case inputs and the verified pass-one object, never from interim premise status or the candidate. Freeze the full catalogue as well as its digest, original affected indices, requirement hashes/selectors, exact lookup/serviced sets, policy and producing identity. Domain-separate the batch digest over the exact frozen body excluding its digest field. Use a deterministic `rooted-pass-two-…` observation ID, tool `rooted-census-certificate`, and the existing acquisition role/phase in the same run/attempt/session; use that ID as the deterministic `CallID` under the full observation identity. Keep pass number separately in `AcquisitionCall`. Continue using `rootedCatalogueDigest` over its reviewed catalogue representation, not a hash of a differently tagged wire struct.
- [ ] **Step 3:** Extract the live pass-one machinery so both calls share one `FindingBudget` reservation and deadline; do not call the public pass-one function and acquire a fresh reservation. Before dispatch check capability and remaining allowance. Before commit check strict decoding, exact length, canonical typed statement size, envelope size, checker result, refs and record/archive hashes. Charge the call on execution and bytes only at the deadline-aware commit boundary. Commit pass-two observation, exact bytes, rederived findings and nonserialized admissions together. Refusal preserves independently accepted pass-one evidence and exact scoped residuals; no pass-two success row, ref or byte charge survives. Treat drift or malformed claimed success as integrity failure, not an open measurement.
- [ ] **Step 4:** Extend strict v5/v3 handling by policy and pass/tool pairing, with at most two matching observations and no orphan payloads. Replay independently rebuilds both requests and verifies the two successful calls or the typed stop, their raw canonical hashes/lengths and full refs. Recompute findings and admissions. Project `NO_INVOCATION_ROUTE` only onto exact authority-grounded operation keys; project `COMPLETE_EMPTY`/`ALL_DISABLED` only onto the exact reviewed launcher keys with paired build/census refs. Preserve the old pass-one package and module facts. Reuse the existing `AcquisitionFinding` kinds and `EvaluatePrerequisites` / `BuildTriageAnswerV7` prerequisite path, not a synthetic v4 record or a second negative-answer policy. An enabled or unknown route has no blocker admission.
- [ ] **Step 5:** Rerun the focused command → **PASS**. Assert every decisive census finding has two full refs and an exact matching private admission; separate one-pass and two-pass readers cannot reinterpret each other's inconsistent records.

**Acceptance:** Live qualification and offline acquisition rederivation produce the same scoped facts, residuals and admissions. Neither accepts stored admission state or a detached pass-two payload.

### Task 6: Define portable case and role admission inputs

**Depends on:** Task 5 admission interface; can start after its contract is fixed.  
**Files:** Create `internal/productb/triage/portable_case.go`, `portable_role_admission.go` and their tests; document the allowlist in `docs/dev/specs/rooted-attestation-wire.md`. Use existing live checks in `factgate.go`, `agent_artifacts.go`, `agent_contract.go`, and `internal/productb/verify/assessment.go`.

**Interfaces:**
- Consumes: verified Stage 0 case/review pins, `ValidateRoleEvidence`, `ClaimVerifier.VerifyClaims`, exact role observation keys, blind seal and reveal bindings, and `ResolutionInput` / recommendation inputs.
- Produces: source-free `PortableCaseInputs` and `PortableRoleAdmissions`; pure, strict verification that returns the checked inputs for the existing reducers. An input whose semantics cannot be preserved is ineligible for portable publication.

- [ ] **Step 1:** Add `TestPortableCaseInputs` and `TestPortableRoleAdmissions`: changed affected index/review material, duplicate or foreign role ID, swapped blind/reveal/challenge identity, altered quote-check attestation, removed decisive input and injection of source/path/command canaries. Run `go test ./internal/productb/triage -run '^TestPortable(CaseInputs|RoleAdmissions)' -count=1` → **FAIL** before implementation.
- [ ] **Step 2:** Encode independently authorized finding/target/profile/scope and digest-only build/provisioning coordinates plus exact advisory and portable reviewed bytes sufficient to regenerate the planner and requests. `affected.ReleasePackageScopeBinding.Build` includes serialized `Repository`, `BinaryPath` and other potentially private fields; do not copy it wholesale or strip it and claim its legacy hash still verifies. Verify the full binding live; carry a source-free projection with the legacy identities as externally pinned digest joins. Recompute all portable identities, planner inputs and branch sets from the checked projection. Neither an archive-supplied case nor the census signer appoints the reviewed authority.
- [ ] **Step 3:** Encode closed per-role rows for exact claim/evidence IDs, full owner/observation identity, locator/span/digests, check kind/version/result and exact contradiction/disconfirmation bindings. For byte-dependent checks, use a separately configured authorization scoped to **role admission**, with a domain-separated signed projection derived after the actual live checks. Do not grant the existing build/census signer arbitrary signing authority. Bind raw investigator, blind seal, reveal and challenge artifacts by digest, not raw content. Keep model claims as inputs to review/resolution, never as proof facts. Derive the required input set from the original decisive/review dependencies before projecting; a missing representation must block publication, not become `verified: true` or a silently dropped premise.
- [ ] **Step 4:** Rerun the focused command → **PASS**. Test matching live and portable reducer inputs, including a checked byte-dependent role input; a digest-only copy of an old result must not be enough.

**Acceptance:** Replay can reconstruct what the reducers consume without a lookup into raw Stage 0 or role archives, and refuses a decisive input that cannot be represented.

### Task 7: Publish and replay v8 with the same reducers

**Depends on:** Tasks 5–6.  
**Files:** Create `internal/productb/triage/agent_portable.go` and `agent_portable_test.go`; wire `internal/productb/agentauto/runner.go`, `internal/productb/triage/{composer,agent_artifacts,agent_replay,rooted_acquisition_versions}.go`, and `cmd/izyan/triage.go`. Update version-aware readers that serve the new path; preserve old schemas and behavior.

**Interfaces:**
- Consumes: `Runner.acquireEvidence`, `Composer.ComposeAgentDecision`’s common input seam, `ArtifactWriter.WriteAgentArtifacts` / `PrepareAgentReplay` dispatch, `BuildTriageAnswerV7`, `BuildTriageRecommendation`, `ResolveAgentDecision`, Tasks 5–6.
- Produces: explicitly enabled rooted capture and `decision-package.v8` / `agent-manifest.v2` publication; strict offline replay with independently configured policy. Use those common reducers for answer, recommendation and resolution, not saved results or a new evaluator.

- [ ] **Step 1:** Add `TestPortableRootedPublicationReplay`, `TestPortableRootedPublicationTamper` and a runner/CLI dispatch test. Cover a decidable source-backed control and a scoped open result; rehash tampering after proof, role input or decisive ref is dropped. Run `go test ./internal/productb/triage ./internal/productb/agentauto ./cmd/izyan -run '^TestPortableRooted' -count=1` → **FAIL**.
- [ ] **Step 2:** At the runner acquisition seam select rooted capture **before** constructing historical acquisition tools, using independently provisioned pins and client. Writer stages only allowlisted v8 artifacts and checks them using the same pure rederivation used by replay. Compare findings, proof refs and admission-derived inputs, answer, recommendation and resolution before publishing. Bind contained artifact names, schemas, sizes, hashes and run/attempt in the v2 manifest; publish last, with no orphan success or action on failure. Keep raw witnesses in separate opt-in private storage. Do not publish a failed v8 attempt by quietly writing v7.
- [ ] **Step 3:** Dispatch CLI/replay by decision and manifest versions before decoding payloads; verify the exact v5/v3 pair and external policy, and independently rederive everything the writer checks. Use a clean sandbox or isolated subprocess with only the portable tree and verifier policy: no checkout, module store, toolchain, worker socket, audit directory, network, or model. Replay creates no action. A certificate adds no authority to the existing resolution gates; deterministic rollout runs in shadow.
- [ ] **Step 4:** Rerun the focused command → **PASS**. Inspect **every required file**, including decision/recommendation/resolution text and manifest entries, for private canaries. Test schema mixing, missing policy, unknown rules and a legacy v7 package surviving rooted-production rollback.

**Acceptance:** An independently checked control publishes and replays to matching findings, proof references, answer, recommendation and resolution with no private inputs or source bytes. Integrity failure prevents publication or replay, not merely a change in display.

### Task 8: Run pinned deterministic lanes and record the promotion gate

**Depends on:** Tasks 1–7.  
**Files:** Extend `internal/productb/triage/rooted_build_pinned_test.go`, add `rooted_census_pinned_test.go` alongside it; modify `tools/triage-test-lanes/{main,main_test}.go`, `docs/{architecture,cli}.md`, `docs/dev/gap-analysis.md`, and `eval/README.md`.

**Interfaces:**
- Consumes: `requireTriageFixture`, `rootedPinnedToolchain`, `rootedPinnedModuleStore`, `testdata/integration-fixtures.json`, `testdata/gitleaks-release-scope.json`, the captured advisory/review inputs, and production Task 7 entrypoints.
- Produces: required, named fixture gates and an observed report distinguishing pipeline acceptance, linked-coverage acceptance, and case closure.

- [ ] **Step 1:** Register `TestGitleaksRootedCensusDefaults`, `TestGitleaksRootedCensusHTTPProfile` and `TestEchoRootedCensusOperation` in their lanes. Keep `TestGitleaksAcquisitionLeavesCensusOpen`, `TestEchoAcquisitionLeavesOperationAndSiblingOpen` and both pass-one attestation tests. Require real independently pinned toolchain/module material and a complete pass one for any credited pass-two measurement; a test that logs an unmet prerequisite and returns does not count as success.
- [ ] **Step 2:** Gitleaks uses the `f487f853…` fixture, Dockerfile-bound literal `.`, Linux/amd64, CGO off, and the **two** `affected[0]` launcher keys for the `chunkedReader.Read` / `readChunkLine` mechanism branches. Report the exact linked stdlib/Cobra/pflag frontier and first missing obligations, not merely the application diagnostics path. Defaults block both keys only from a valid closed census; a valid open result leaves unproved keys open. HTTP-enabled uses a separately pinned attempt, command and mode; require cross-replay refusal and either a checked enabled route or its exact missing transfer. No source profile may settle shipped stdlib applicability or topology. Echo exercises the operation variant and keeps the authenticated `affected[1]` exclusion separate from `affected[0]`; neither inherits the other's result.
- [ ] **Step 3:** Run the required pinned lanes:
  ```sh
  go test ./tools/triage-test-lanes -count=1
  go run ./tools/triage-test-lanes \
    -fixture-root "$IZYAN_TRIAGE_FIXTURE_ROOT" \
    -lanes echo,gitleaks,caddy,headscale -allow-partial \
    -out /tmp/triage-rooted-census
  ```
  Record raw stream sizes privately, signed typed size, opening/proof/envelope sizes, elapsed time, executed calls and the reservation before/after **each pass**. Assert remaining bytes equal initial reservation minus accepted canonical bytes, with qualification inside the deadline. The documented Gitleaks pass-one **2,128-byte envelope / 260,016 bytes remaining** is a baseline, not a pass-two result.
- [ ] **Step 4:** Run historical regressions once:
  ```sh
  go test ./internal/productb/triage -count=1 \
    -run '^(TestV4OperationArchiveReplay|TestV4AnchoredOperationResiduals|TestV4LauncherCensusOfflineRoundTrip|TestV4LegacyHashesIgnoreNewFields|TestV7AcquisitionArchiveReplay|TestAgentReplayV6ArchivedObservationQuote|TestAgentArtifactsWriteAndReplaySuccess|TestDecisionPackageV4ProofContract|TestAgentReplayRejectsHistoricalAndUnsupportedSchemas)$'
  ```
  Preserve both the legacy v2 operation receipt that can replay a negative under v4 and the old source-only receipt that stays open. Caddy and Headscale stay on their existing paths.
- [ ] **Step 5:** Document the measured results, precise unclosed obligations, provisioning, offline boundary and rollback. Retire only limits actually disproved. No live model attempt or automatic closure action is part of this gate.

**Acceptance:** Deterministic lanes exercise actual production measurement, qualification, publication and offline replay within the unchanged limits. A genuine `UNRESOLVED / COVERED` with exact residuals passes the pipeline gate, not the case-closure gate. The linked-coverage gate is unmet if an entire required framework/stdlib boundary is still unmeasured, even if that gap was correctly reported.

## Dependency / Execution Order

**Design step 3:** Task 1 → Task 2 → Task 3 → Task 4.  
**Design step 4:** Tasks 1–4 → Task 5; Task 6 can proceed once Task 5’s admission interface is fixed. Tasks 5–6 → Task 7.  
**Design step 5:** Task 7 → Task 8.

**Stop promotion** on missing trust provisioning, unsound or unrepresentable facts, any unchecked route or writer, a required proof that exceeds the typed/envelope/reservation/deadline limit, or a decisive input that cannot be made portable. Report the exact failed boundary and measured constraint. Do not widen trust, change the profile, reinterpret the frozen wire, raise limits, or use a private replay dependency to obtain closure.

No files were changed and no checks were run for this planning assignment.
# Rooted Attestation Implementation Plan

**Goal:** Freeze the trust and wire contracts for rooted build attestations and census certificates, then replace raw pass-one inventory transport in the new acquisition lane with compact, authenticated build evidence.

**Architecture:** An independently configured worker measures the frozen build and signs table commitments. Triage verifies the signed statement and exact lookup proofs, then feeds the resulting package and module facts to the existing prerequisite reducer. The new lane produces a source-free pass-one acquisition artifact; it does not publish a portable decision or execute pass two.

**Tech stack:** Go 1.25+, standard-library JSON, SHA-256 and Ed25519, existing `golang.org/x/mod` module validation, `go test`, and `tools/triage-test-lanes`.

**Spec:** `agent://ReplayCertificateDesign`, approved design, steps 1–2 only. Task 1 records the normative wire contract in `docs/dev/specs/rooted-attestation-wire.md`.

## Global Constraints

- Retain **2 passes, 8 executed calls, 60 seconds, and 256 KiB returned**; retain **120 KiB typed data and 128 KiB full proof envelope**. The tighter finding reservation or caller deadline wins. Count the exact accepted envelope, including signatures and openings. No truncation, second inventory, extra batch, or off-budget proof sidecar.
- Portable bytes are allowlisted: identities, relative locators, spans, digests, typed facts and residuals, exact references, and separately reviewed decision inputs. No captured source, `.mod` bodies, ZIPs, stdlib bodies, `go list` streams, recipe bodies, transcript excerpts, `CapturedSourceSpan.FileText`, host paths, credentials, or arbitrary proof literals. Private inputs and scratch are not a replay dependency.
- Preserve existing writers, readers, bytes, hashes, and admission behavior by default. A failed attested capture never falls back to `package-inventory` or a historical census. Do not relabel, strip, or re-sign historical artifacts.
- Freeze the pass-two **contract**, not its implementation. No census producer, transfer/guard checker, pass-two invocation, role-material projection, portable decision writer, or portable decision replay in this slice. Keep the existing operation and launcher admissions empty in the new lane.
- **Gate: conditional on independent provisioning.** No worker or trust anchor means no admitted fact. Missing capability, incomplete measurement, cancellation, and budget exhaustion are typed gaps. A claimed success with a bad signature, altered opening, mismatched binding, or missing producing call is an integrity failure, not a gap or a reason to try another reader.

## Review Focus

| Risk | Owning test or gate |
|---|---|
| A payload appoints its signer, changes case scope, or survives forgery after outer hashes are rebuilt | Tasks 2–3: signed golden fixtures, independently derived pins, fully rehashed substitutions |
| A sorted-map proof confuses a missing projection with authenticated absence | Tasks 2 and 5: position/count/adjacency tests, exact query-set matching, declared and effective owner controls |
| The worker signs unmeasured files or input from a mutable or unpinned cache/toolchain | Task 4: real worker measurement and input-drift controls |
| Failed qualification leaves an orphan success, byte charge, source-bearing preview, or usable selection handle | Task 5: atomic acceptance, archive round-trip, deadline and byte-boundary tests |
| A real scoped sibling exclusion gets mistaken for an operation proof or a case verdict | Task 6: pinned Echo through the production reducer; pinned Gitleaks preserves both launcher obligations |
| A new decoder changes historical meaning | Tasks 3 and 6: separate acquisition, receipt, archive, and decision-version regressions |

### Task 1: Freeze the source-free wire schemas and canonical codec

**Depends on:** None  
**Files:**
- Create: `docs/dev/specs/rooted-attestation-wire.md`, `internal/rootedproof/wire.go`, `internal/rootedproof/canonical.go`
- Test: `internal/rootedproof/wire_test.go`, `internal/rootedproof/testdata/`

**Interfaces:**
- Consumes: the approved design, existing `triage.ObservationKey` and `PrerequisiteKey` field semantics. `internal/rootedproof` must not import triage, evidence tools, or Go analysis.
- Produces: `BuildRequest`, `BuildAttestation`, `CensusRequest`, `CensusCertificate`, `ObservationIdentity`, `BranchKey`, `Residual`, `EncodeCanonical`, and strict `DecodeBuildRequest`, `DecodeBuildAttestation`, `DecodeCensusRequest`, `DecodeCensusCertificate`. Decode validates the wire shape, not measurement authority or census conclusions.

- [ ] **Step 1: Add canonical-wire tests.** Add `TestRootedWireCanonical` and `TestRootedWireClosedSchemas`: round-trip both variants byte-for-byte; reject duplicate keys at any depth, unknown fields, trailing bytes, case aliases, noncanonical numbers/escapes, invalid UTF-8, unsorted or repeated set rows, forbidden paths, wrong variant body, and unknown schema, semantics, rule or residual codes.
- [ ] **Step 2: Run** `go test ./internal/rootedproof -run '^TestRootedWire' -count=1` **→ FAIL** until the codec and fixtures exist.
- [ ] **Step 3: Specify one encoding.** Use UTF-8 JSON with lexicographically ordered object keys, no whitespace outside strings, Go `encoding/json` string escaping, canonical decimal integers, lowercase fixed-width hex digests/signatures, and no floats. Specify mandatory versus omitted fields; required empty arrays are `[]`, not `null`. Sort unique set arrays by their documented tuple keys; never sort argv, event indices, operand order, or ordered proof steps. Check input size and nesting before decoding, reject duplicates before typed decoding, and require byte equality with canonical re-encoding. Never canonicalize malformed incoming evidence into acceptable evidence. Keep existing historical canonicalizers unchanged.
- [ ] **Step 4: Write the normative field tables and implement their wire types.** Include these bindings:

  | Wire object | Required contract |
  |---|---|
  | `BuildRequest` — `rooted-build-request.v1` | `variant` (`operation` or `launcher`); full producing observation identity; policy epoch; finding/input, content/revision, prepared scope, target and profile identities; configuration-policy digest and mode; root kind, module root, literal entrypoint and import path; release-only relative recipe identity; expected measured/effective build identities, toolchain distribution pin, exact package/module argv; advisory and reviewed-material pins; original affected indices; frozen branch universe, exact serviced keys, and exact typed lookup keys. Bind the pinned GOOS, GOARCH, tags, platform features, CGO, module/workspace/vendor mode, overlay policy, replacements and language/source-selection semantics. Do not embed a legacy `BuildContext` or `ProductSnapshot` with path-bearing fields. |
  | `BuildAttestation` — `rooted-build-attestation.v1` | `variant`, `statement`, `signature`, `openings`. The signed statement binds the request digest and full observation identity, trust epoch/key ID, `go-rooted-selection.v1`, measured build and input identities, and `complete` or `gap`. Complete statements carry `(root,count)` for selected-module rows and their path indexes, package/import rows, selected-file rows and both rooted-owner indexes; bind the selected stdlib identity and raw stream digests/sizes. Gap statements carry typed residuals and no usable complete roots or openings. No serialized exclusion flag. |
  | `CensusRequest` — `rooted-census-request.v1` | Exact pass-two observation identity; build request digest; pass-one full observation key, canonical envelope digest and signed build statement digest; same case, variant, and exact frozen batch/key set. `operation` binds requirement hashes and exact declared receiver/member selectors, including pointer/value distinction. `launcher` binds reviewed authority hash, exact catalogue, authorized branch keys and configuration mode. `SOURCE_ARGUMENT_SELECTION` has its own command/configuration identity; it cannot borrow `SOURCE_DEFAULTS_ONLY` evidence. |
  | `CensusCertificate` — `rooted-census-certificate.v1` | `variant`, signed `fact_statement`, `openings`, `proof`, typed `residuals`. Separate `go-rooted-facts.v1` normalization and `rooted-census-rules.v1` proof version. Bind exact census request, pass-one statement and envelope, producing call identity, authenticated root and unit event-bucket commitments, and selected-file bindings. The authority signs facts, **not** the producer’s proof, omissions or outcome. Do not put verdict or authoritative display fields on the wire. |

  Define `BranchKey` from the existing tuple `(advisory digest, original affected index/selector, target identity, profile digest, branch, premise kind, subject)`; wire it as fields, not the NUL-separated internal key. Define exact row schemas: module coordinate plus declared/effective mapping and authenticated material IDs; package/import row plus owner; selected-file row plus typed origin, relative path, digest and size; owner index keyed by exact module path with typed package/coordinate records. Local replacements have an effective module identity plus pinned relative directory/tree identity, never an absolute path substituted for a module name.

  For the census contract, enumerate the closed event kinds and their operands: root/initializer identity; control-flow successor; call/dispatch/callable binding; callback registration/execution; scheduling with captured-versus-later reads; writes, escapes and invalidations; and unsupported transfers. Unit/site IDs bind selected file digest, byte span, package/owner, declaration, receiver and call kind. Define complete indexed buckets and the typed proof rows for root state, successor transfer, call/return/callback, join, checked false cut, and exact-code summary application. Summaries must account for callbacks, returns, writes, escapes and subject entry. An unsupported transfer is a residual, not an omitted event; an unknown rule version is rejected. Record that `NO_INVOCATION_ROUTE`, `COMPLETE_EMPTY`, and `ALL_DISABLED` are **derived** results and that a possible route cannot supply a blocker. Keep this work to types, shape validation and fixtures.

  Use closed `(reason, scope/key or unit/site, missing_measurement)` enums/identities for residuals. Include cases for incomplete package/module streams, unsupported selection/effects, unavailable pinned inputs, unknown dispatch/writers/guards, interruption, live limits, wire limits and unavailable census. No stdout or subprocess error text may populate these fields.
- [ ] **Step 5: Rerun** `go test ./internal/rootedproof -run '^TestRootedWire' -count=1` **→ PASS**. Check that the golden byte fixtures cover release-main and library/API roots, including literal `.` and `./middleware`, without copying a checkout file.

**Acceptance:** Both payload variants have closed, documented and tested schemas. The pass-two contract distinguishes signed facts from untrusted proof steps, but no census logic or admission exists.

### Task 2: Implement commitments, trust verification, and valid signed controls

**Depends on:** Task 1  
**Files:**
- Create: `internal/rootedproof/commitment.go`, `internal/rootedproof/trust.go`, `internal/rootedproof/build_verify.go`
- Modify: `docs/dev/specs/rooted-attestation-wire.md`
- Test: `internal/rootedproof/commitment_test.go`, `internal/rootedproof/trust_test.go`, `internal/rootedproof/testdata/`

**Interfaces:**
- Consumes: Task 1 wire types and canonical bytes.
- Produces: `TableCommitment`, `MembershipOpening`, `NonmembershipOpening`, `BuildTableSet`, `CommitBuildTables`, `VerifyLookup`, `TrustPolicy`, `VerifyBuildAttestation`, and opaque `VerifiedBuild`. `VerifyBuildAttestation` takes the independently expected request and policy, not expectations inferred from the receipt.

- [ ] **Step 1: Add `TestRootedCommitment`, `TestRootedBuildTrust`, and `TestRootedBuildRepinnedTamper`.** Start with valid independently signed operation and launcher attestations. Check membership, boundary and interior nonmembership, and the empty table. Reject nonadjacent neighbors, wrong position/count/table, an altered row, missing or additional query, a bundled/self-appointed key, a key authorized only for another epoch or statement kind, cross-build/session/attempt substitution, and unknown semantics—even after transport and record hashes are recomputed.
- [ ] **Step 2: Run** `go test ./internal/rootedproof -run '^TestRooted(Commitment|Build)' -count=1` **→ FAIL** until the primitives exist.
- [ ] **Step 3: Implement sorted commitments.** Sort unique key bytes in each named table. Use distinct leaf/node/root/empty domains; commit the table ID, leaf index and canonical row, and bind the count at the root. Document one tree shape: recursively split at the largest power of two strictly below the subtree size, with explicit zero- and one-leaf cases. Derive proof orientation and length from verified position/count; do not accept supplied direction as authority. Nonmembership needs two verified adjacent leaves bracketing the key, the authenticated first/last boundary, or the authenticated empty root. A census root/unit bucket commits to every event in index order; an opening for selected events cannot authenticate a complete bucket. Freeze its encoding and domain here, without a census verifier.
- [ ] **Step 4: Implement the trust policy and build verifier.** `rooted-measurement-trust.v1` has immutable epochs scoped to `(key ID, Ed25519 public key, statement kind, normalization version)` and separate accepted proof-rule versions. Load policy from an independently configured source, never from an artifact or an environment field controlled by the run. Permit explicit historical epochs; do not infer freshness from signatures or silently consult current time. Define digest/signature inputs as ASCII domain label, NUL separator, and canonical bytes, with separate labels for requests, statements, table nodes and proof identity. Keep the observation payload SHA-256 as the transport join; it is not a trust anchor. The verifier must compare the full expected request, observation key, key authorization, signature, and exact proof coverage before returning `VerifiedBuild`. A signed gap verifies as a gap and exposes no successful linkage lookup.
- [ ] **Step 5: Rerun** `go test ./internal/rootedproof -run '^TestRooted(Commitment|Build|Wire)' -count=1` **→ PASS**. Check that module paths shared by different tables and indexes cannot replay openings across domains.

**Acceptance:** Valid signatures and openings are accepted without source; tampered tables, untrusted keys, wrong versions, and foreign bindings are rejected independently of transport hashes. The verification package performs no filesystem, network, or toolchain I/O.

### Task 3: Derive exact case pins and separate historical dispatch

**Depends on:** Tasks 1–2  
**Files:**
- Create: `internal/productb/triage/rooted_acquisition_pins.go`, `internal/productb/triage/rooted_acquisition_versions.go`
- Modify: `docs/dev/specs/rooted-attestation-wire.md`
- Test: `internal/productb/triage/rooted_acquisition_pins_test.go`, `internal/productb/triage/rooted_acquisition_versions_test.go`

**Interfaces:**
- Consumes: `PrerequisitePlanInput`, `PrerequisiteRequirementBinding`, `BuildPrerequisitePlan`, `moduleBearingEntryBindings`, `entryCoveredBranches`, `releaseClosureKey`, `operationCensusReleaseGate`, `eligibleOperationCensusRequirement`, `operationSelectorFromRequirement`, `operationAuthorityGrounded`, and `deriveLauncherCensusCohort`.
- Produces: `RootedCaseInput`, `RootedCasePins`, `PrepareRootedCasePins(RootedCaseInput) (RootedCasePins, error)`, and a deterministic `BuildRequest` for an authorized attempt. The pin value includes the exact census batch inputs, not a live pass-two request or tool call.

- [ ] **Step 1: Add `TestRootedCasePins` and `TestRootedVersionDispatch`.** Exercise original affected index 0 versus a sibling, changed requirement/advisory bytes, foreign root/profile/build, conflicting variant or configuration authority, and a changed run/attempt/session. Verify that changing transient premise statuses does not change the authorized key set once the case is pinned. Assert that legacy readers reject attested payloads or records and that the attested reader does not reinterpret a legacy inventory as a signed build.
- [ ] **Step 2: Run** `go test ./internal/productb/triage -run '^TestRooted(CasePins|VersionDispatch)$' -count=1` **→ FAIL** until pins and dispatch exist.
- [ ] **Step 3: Build pins from independently supplied case material.** Start from verified Stage 0 inputs and original advisory bytes, including reviewed supplemental material. Recompute the requirement binding and expected scope/profile/build joins using the existing helpers. Derive the operation cohort from all eligible, independently grounded keys in the selected variant, not from the subset left open after looking at a producer payload. Use `deriveLauncherCensusCohort` for the reviewed launcher universe. The case policy selects one variant for the attempt; any other obligations stay open. Derive selected-module and owner queries from every exact module-bearing original entry; derive package queries from the exact release-closure package premises. Preserve sibling relevance and package residual ownership. Use the same full tuple as `ObservationKey` with positive attempt and acquisition role/phase; allocate one deterministic pass-one ID before handing the request to the worker. An absent pin is never a wildcard.
- [ ] **Step 4: Document and test the dispatch matrix.** Write `evidence-acquisition.v5` / `acquisition-observation-archive.v3` only for the staged rooted lane. Keep `EvidenceAcquisitionSchemaVersion` at v4 and do not add v5 to the legacy `EvidenceAcquisition.SchemaValid` switch. Keep `BuildAcquisitionArchive`, `ValidateAcquisitionArchive`, `RederiveAcquisitionFindings`, and `ReadObservationArchive` on their existing historical types and paths. In particular:
  - Acquisition v2 retains its historical policy; acquisition v4 retains full-key archives and source recomputation.
  - `rooted-operation-census-receipt.v2` under acquisition v4 can still admit a remote negative when the archived witnesses reproduce it. Older source-only captures that cannot close stay open. The v4 launcher replay still recomputes from its archived source.
  - Historical `decision-package.v4` still uses `DecodeHistoricalDecisionPackageV4`; it remains rejected by the live agent replay path as historical. `PrepareAgentReplay` and the existing v5/v6/v7 decision paths stay unchanged. Reserve `decision-package.v8` / `agent-manifest.v2` for portable publication; do not register either in this slice.
  - Version selection precedes payload interpretation. Unsupported version or cross-generation pairing is a hard refusal. Rollback disables starting new rooted captures, not reading valid captures of either supported family.
- [ ] **Step 5: Run** `go test ./internal/productb/triage -run '^(TestRooted(CasePins|VersionDispatch)|TestV4LegacyHashesIgnoreNewFields|TestHistoricalV1AcquisitionHashSemantics|TestDecisionPackageV4ProofContract|TestAgentReplayRejectsHistoricalAndUnsupportedSchemas)$' -count=1` **→ PASS**.

**Acceptance:** The exact request and authorized batch can be reconstructed without consulting a worker response. Historical and attested formats are separate, and enabling step 2 cannot change the current decision-package writer.

### Task 4: Measure and sign the rooted build in the private worker

**Depends on:** Tasks 1–2; uses the frozen request contract, not triage internals  
**Files:**
- Create: `internal/evidencetools/rooted_build_attestation.go`, `internal/evidencetools/rooted_build_inputs.go`, `cmd/izyan-rooted-measure/main.go`
- Modify narrowly, for shared input primitives: `internal/goanalysis/operation_module_zip.go`, `internal/evidencetools/operation_module_archives.go` as needed; keep legacy capture and its limits unchanged.
- Test: `internal/evidencetools/rooted_build_attestation_test.go`, `cmd/izyan-rooted-measure/main_test.go`

**Interfaces:**
- Consumes: independent expected request, immutable checkout/tree pin, module-material pins, toolchain-distribution pin, authority epoch/key and worker limits. Reuse `repository.CaptureContentManifestBounded` / `ValidateContentManifest`, `affected.BindReleasePackageScope`, `EntrypointListArgs`, `ReleaseModuleSelectionArgs`, `RecordEntrypointPackageInventory` / `AdmitScope`, and `RecordReleaseModuleSelection` / `AdmitRelease`.
- Produces: `RootedMeasurementClient.MeasureRootedBuild(ctx context.Context, canonicalRequest []byte, maxReturnedBytes int64) ([]byte, error)` and a worker implementation that measures, commits and signs. The response is a canonical proof envelope; no source objects cross this interface.

- [ ] **Step 1: Add `TestRootedBuildWorker`, `TestRootedBuildWorkerInputDrift`, and `TestRootedBuildWorkerLimits`.** Use the real measurement path on a small pinned module, with a worker-owned test key and a separately pinned verifier. Cover library and main roots; truncated/failed streams; altered tags, files, embed data, or replacement; missing/changed `.mod`, ZIP or stdlib bytes; unknown owner; untrusted toolchain; cancellation; and envelope refusal. Inject stream failures only at the command boundary. Do not replace the worker or signer with a stub in the positive control.
- [ ] **Step 2: Run** `go test ./internal/evidencetools ./cmd/izyan-rooted-measure -run '^TestRootedBuildWorker' -count=1` **→ FAIL** until the worker exists.
- [ ] **Step 3: Implement the private input boundary.** Run a separately provisioned local worker under an identity that owns its signing key and immutable input configuration; use a restricted Unix socket for the request/response. Only exact prepared request bytes and a tighter byte allowance are accepted. Do not expose a sign-bytes, sign-table, path, argv, environment, or arbitrary root endpoint. Bind the configured attempt and reject a different request before running Go. Provision the checkout, a protected offline module store, and the exact Go distribution independently of the producer. Verify their pins; a Go version string, ambient `GOROOT`, mutable extracted cache, or cache `.ziphash` alone is not an input identity.
- [ ] **Step 4: Reuse existing admissions on one private measurement.** Execute the two pinned `go list` commands once in the same literal module root, toolchain and build environment. Use bounded stdout/stderr and an explicit environment (`GOTOOLCHAIN=local`, no proxy or network, no ambient flags); do not route the new worker through the ambient/unbounded `toolaudit.Run` path. Check EOF, command success, root/graph scope and selected-module admission before commitment. Read the additional selected-file/embedding fields privately from the same package stream; do not add them to the legacy wire type. Bind normalized coordinates to authenticated material, check manifest identities and language directives, and hash actual selected source, embed and other supported build inputs, including selected stdlib files. For effective remote modules reuse the hardened ZIP parser/checksum logic and authenticate `.mod` separately, including module-only legacy `.mod` when the ZIP has none. Require immutable or authenticated module metadata actually used for selection, even if it contributes no linked package. A local replacement must resolve within pinned content with unambiguous ownership; an unverified replacement or unsupported mode is a gap, not an omitted input.
- [ ] **Step 5: Bound private work separately and emit only proofs.** Require positive worker limits for per-stream and cumulative input, decoded rows/files, inflated archives, scratch and process memory; set finite installed ceilings and allow tighter limits, all within the acquisition deadline. Reuse the existing ZIP/file validation primitives with a distinct live allowance, not the legacy 88 KiB attachment or 256 KiB captured-source limit. Check cancellation during reads, verification and table construction. Build indexes from **all** admitted rows, then generate openings for exactly the request keys. Carry the observed package/module stdout lengths and digests, not their bytes. Oversized proofs are refused, never trimmed. Keep any pass-one private capture bound to its exact statement and attempt, for the lifetime of the acquisition only; no pass-two consumer or audit sidecar is added here.
- [ ] **Step 6: Rerun** `go test ./internal/evidencetools ./cmd/izyan-rooted-measure -run '^TestRootedBuildWorker' -count=1` **→ PASS**. Assert that successful envelope bytes and wire-visible errors contain neither fixture content canaries nor absolute worker paths.

**Acceptance:** A separately keyed, source-backed worker can produce a valid attestation over one measured inventory. It cannot sign caller-provided facts, derive absence from a successful prefix, or represent an unverified input as complete.

### Task 5: Replace pass-one transport and project verified facts through triage

**Depends on:** Tasks 2–4  
**Files:**
- Create: `internal/productb/triage/acquisition_v5.go`, `internal/productb/triage/rooted_build_witness.go`
- Test: `internal/productb/triage/acquisition_v5_test.go`, `internal/productb/triage/rooted_build_witness_test.go`

**Interfaces:**
- Consumes: `RootedCasePins`, the worker client, `VerifyBuildAttestation`, `FindingBudget`, `AcquisitionReservation`, `ObservationKey`, `ReachabilityObservationRef`, and the existing prerequisite reducer.
- Produces: `AcquireRootedBuild`, `RootedAcquisitionRecord`, `RootedAcquisitionArchive`, `RederiveRootedBuildFindings`, and an in-memory verified selection reference consisting of full observation key, envelope digest and statement digest. Only this reference can identify a future pass-two input.

- [ ] **Step 1: Add `TestRootedAcquisitionAtomicCommit`, `TestRootedAcquisitionByteBounds`, `TestRootedAcquisitionArchive`, and `TestRootedBuildMembershipReducer`.** Cover exact-fit and one-byte-over typed, envelope and remaining-reservation bounds; unavailable/zero reservation; cancellation after worker return but before commit; missing/foreign calls; bad byte count; rehashed payload tamper; unreferenced payload; one call only; no fallback tool; and no residual source-bearing copy. Include selected-but-not-linked, not-selected/not-linked, declared-linked, effective-linked, same-prefix sibling, and local-replacement ambiguity controls. A copied serialized exclusion without the valid opening must not block.
- [ ] **Step 2: Run** `go test ./internal/productb/triage -run '^TestRooted(Acquisition|BuildMembershipReducer)' -count=1` **→ FAIL** before integration.
- [ ] **Step 3: Stage and qualify the one pass-one response.** `AcquireRootedBuild` is the opt-in production acquisition entry point for this slice: it uses `FindingBudget.ReserveAcquisition`, `ChargeAcquisitionCall`, `ChargeAcquisitionSourceBytes` and `ReleaseAcquisition`; use the earliest caller, reservation or 60-second deadline. Record one `rooted-build-attestation` pass-one call with exact canonical arguments, serviced keys and full observation key. Pass two has no executed calls. Do not send the response through `DeterministicTools.Call`, which can cache or record before triage qualification. Verify typed/envelope sizes, expected request, trust, proofs and deadline before charging accepted bytes or exposing a selection reference. Commit the observation/ref, byte count and in-memory qualification together. A verified, retained gap costs its exact returned bytes but grants no lookup; a refused or corrupt candidate leaves no successful observation, committed response bytes or selection reference. A consumed call still counts against the call budget.
- [ ] **Step 4: Use the existing reducer, not a second decision path.** In `rooted_build_witness.go`, derive the exact selected-path membership or nonmembership and then require authenticated nonmembership in **both** rooted-owner indexes. Check the original advisory path and the matching declared/effective aliases from the authenticated selection mapping. Reject ambiguous or inconsistent mappings; any relevant owner defeats exclusion. Set `affected.RootedModuleMembership` from the checked rows and apply `QualifiedExclusion`. Project only the original entry index and branches from `entryCoveredBranches` as `ReachabilityFactEntryModuleExcluded`; use ordinary prerequisite-absence facts for exact authenticated package misses under the existing branch/scope gates. Positive inventory membership is not positive exploitability evidence. Pass only the rederived facts and independent case scope to `EvaluatePrerequisites` / `BuildTriageAnswerV7`; do not seed the rooted lane from v4 role inventory, legacy locator negatives, or serialized `Qualified` flags. Do not manufacture operation/launcher admissions.
- [ ] **Step 5: Encode and verify the staged acquisition artifact.** The v5 record carries the schema/policy, scope and case/request digests, attempt, pass/call log, accepted byte count, full observation refs, typed residuals and rederived finding/record hashes. Use the existing call/ref identities but an allowlisted archive v3 shape containing only full keys, canonical arguments and a digest-addressed proof payload table; no generic `RecordedObservation`, `SourceSpans`, role pool or private handles. `RederiveRootedBuildFindings` takes independent case pins and trust policy, strictly joins the exact successful call/ref/payload/hash/length and reruns the build qualifier. Its rederived findings and refs must equal the recorded projection. Reject any orphan success, unsupported payload or extra archive material. This is **acquisition-artifact** verification, not portable decision replay; do not connect this record to `Runner.acquireEvidence`, `WriteAgentArtifacts` or `PrepareAgentReplay` in this slice.
- [ ] **Step 6: Rerun** `go test ./internal/productb/triage -run '^TestRooted(Acquisition|BuildMembershipReducer|CasePins|VersionDispatch)' -count=1` **→ PASS**. Verify a valid artifact can be checked after deleting the worker scratch and without connecting to the worker.

**Acceptance:** The staged acquisition path no longer produces or archives a full inventory observation. One compact authenticated artifact supports exact package/entry facts through the production reducer; failed qualification cannot leave admitted facts, leaked bytes or an accepted pass-two input.

### Task 6: Measure pinned pass-one lanes and lock historical behavior

**Depends on:** Task 5  
**Files:**
- Create: `internal/productb/triage/rooted_build_pinned_test.go`
- Modify: `tools/triage-test-lanes/main.go`, `tools/triage-test-lanes/main_test.go`, `docs/architecture.md`, `docs/cli.md`, `docs/dev/gap-analysis.md`, `eval/README.md`
- Test against: `internal/productb/triage/testdata/integration-fixtures.json`, `gitleaks-release-scope.json`, and the existing frozen advisories and reviewed requirements.

**Interfaces:**
- Consumes: `PrepareRootedCasePins`, the production worker and `AcquireRootedBuild`, `RederiveRootedBuildFindings`, and the existing reducer.
- Produces: measured pass-one size/reservation records and deterministic compatibility gates; no case-closure claim.

- [ ] **Step 1: Add `TestEchoRootedBuildAttestation` and `TestGitleaksRootedBuildAttestation`.** Register them in the existing `echo` and `gitleaks` lanes with the existing locator-only controls; update the lane accounting test. Use `requireTriageFixture` and independently provisioned toolchain/module pins in required mode. Do not substitute the current workstation compiler or allow the worker to calculate its own expected digests. Reuse the existing case preparation patterns in `echo_library_scope_test.go`, `echo_advisory_relation_test.go`, and `gitleaks_authority_test.go`.
- [ ] **Step 2: Run the focused tests in required fixture mode.** They must fail if fixtures, independent pins, runtime bounds, or required assertions are missing; a skipped integration test is not acceptance.
- [ ] **Step 3: Assert the two case-specific results.** Echo measures the library/API root `./middleware`; the production reducer consumes `NOT_SELECTED` plus `NOT_LINKED` for exact `github.com/dgrijalva/jwt-go/v4` and discharges only the `affected[1]` sibling obligations. The linked parent and `affected[0]` operation remain open. Gitleaks measures the literal repository-root `.`, binds the Dockerfile recipe and exactly the two reviewed launcher branch keys, and leaves both launcher obligations open. Neither path executes a pass-two or legacy census tool. Assert both scoped answers remain `UNRESOLVED / COVERED`, with the actual outstanding proof obligation instead of the old raw-wire overflow.
- [ ] **Step 4: Run the pinned pass-one gate** with the approved fixture root and module cache:
  ```sh
  go run ./tools/triage-test-lanes \
    -fixture-root "$IZYAN_TRIAGE_FIXTURE_ROOT" \
    -lanes echo,gitleaks -allow-partial \
    -out /tmp/triage-rooted-pass-one
  ```
  Record raw package-stream bytes, raw selected-module-stream bytes, canonical typed bytes, accepted envelope bytes, reservation before/after, elapsed time, and executed calls **from the actual measurement**. Check `after = before − accepted envelope bytes`; inspect the encoded artifact for source or private metadata copies. The old reported sizes are baselines, not expected new outputs. A precise gap is a valid fail-closed result, but if the pinned successful replacement was not measured, report that acceptance gate as unmet.
- [ ] **Step 5: Run historical compatibility gates once.**
  ```sh
  go test ./internal/productb/triage -count=1 \
    -run '^(TestV4OperationArchiveReplay|TestV4AnchoredOperationResiduals|TestV4LauncherCensusOfflineRoundTrip|TestV4LegacyHashesIgnoreNewFields|TestV7AcquisitionArchiveReplay|TestAgentReplayV6ArchivedObservationQuote|TestAgentArtifactsWriteAndReplaySuccess|TestDecisionPackageV4ProofContract|TestAgentReplayRejectsHistoricalAndUnsupportedSchemas)$'
  go test ./tools/triage-test-lanes -count=1
  ```
  Retain the v2 remote negative control and the source-only open control. Check unchanged v4 acquisition archive bytes/hashes and unchanged v5/v6/v7 decision dispatch. The final implementation integrator handles repository-wide Go checks under `AGENTS.md`; no live model or case-closure attempt is part of these gates.
- [ ] **Step 6: Update docs with observed results.** Describe provisioning, source separation, v5 staged-only status, exact gaps and measured sizes. Retire only the pass-one raw-wire limitation that the pinned gates actually disprove; retain census-frontier, portable-publication and offline-decision gaps. Do not advertise a new `izyan` flag, an offline portable verdict or closure of either case.

**Acceptance:** Both required pinned lanes report actual compact pass-one measurements inside the unchanged budget. Echo earns only its scoped sibling exclusion; Gitleaks retains its exact launcher requirements. Historical artifacts retain their original readers and semantics, and no portable decision is published.

## Dependency / Execution Order

**Design step 1:** Task 1 → Task 2 → Task 3.  
**Design step 2:** Task 4 can run alongside Task 3 after Task 2. Tasks 3 and 4 → Task 5 → Task 6.

If the worker cannot authenticate an input, the complete table cannot be opened within bounds, or the pinned measurements contradict a contract assumption, stop promotion and report the exact failed obligation. Do not broaden trust, change the profile, raise wire limits, or adapt historical evidence into the new lane.

No code or files were changed, and no checks were run for this planning assignment.
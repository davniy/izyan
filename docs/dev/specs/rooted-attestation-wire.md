# Rooted attestation wire contract (v1)

Status: frozen by `internal/rootedproof`. This document is normative for the
four v1 payload schemas and for the canonical codec. Decoding validates wire
shape only; the package also contains a pure table-commitment,
signature/trust and exact-lookup verifier, but measurement authority, census
rules and admission remain separate layers.

## Non-goals

- No producer, signer, census checker, pass-two invocation, portable decision
  writer or admission is specified here. The local pure verifier consumes the
  frozen path shapes and the independently configured trust policy; it is not
  a census checker, producer or admission path.
- The package must not import triage, evidence tools or Go analysis, and its
  verification functions perform no filesystem, network or toolchain I/O. It
  uses only the standard library and `golang.org/x/mod/module` path
  validation.
- No captured source, `.mod` bodies, ZIP bytes, stdlib bodies, `go list`
  streams, recipe bodies, transcripts, host paths, credentials or arbitrary
  proof literals appear on the wire.

## Schemas and versions

| Object | Schema | Signed bytes |
|---|---|---|
| `BuildRequest` | `rooted-build-request.v1` | request is canonical and digest-bound by the statement |
| `BuildAttestation` | `rooted-build-attestation.v1` | `statement` |
| `CensusRequest` | `rooted-census-request.v1` | request is canonical and digest-bound by the fact statement |
| `CensusCertificate` | `rooted-census-certificate.v1` | `fact_statement.statement` |

Separate version identifiers are mandatory fields:

- selection semantics: `go-rooted-selection.v1`;
- fact normalization: `go-rooted-facts.v1`;
- proof rules: `rooted-census-rules.v1`.

An unknown schema, semantics or rules version is rejected. `variant` is
`operation` or `launcher`; the signed statement repeats the variant, and the
outer attestation/certificate variant must equal it.

## Canonical encoding

`EncodeCanonical` produces one byte sequence:

- UTF-8 JSON, no BOM.
- Object keys sorted lexicographically by UTF-8 bytes at every depth.
- No whitespace outside strings.
- Strings use Go `encoding/json` escaping, including HTML escaping of
  `<`, `>`, `&` and control characters.
- Integers are canonical decimal JSON integers with no leading zero, no `-0`,
  and no fraction or exponent. Floats are rejected by the encoder.
- Digests are 64 lowercase hex characters (SHA-256). Signatures are 128
  lowercase hex characters (Ed25519). Neither carries a prefix.
- Required arrays are `[]`, never `null`. `omitempty` fields are omitted when
  absent; the tables below mark the optional fields. `TableOpening.paths` is
  required for nonempty row openings but may be omitted or `[]` for a complete
  event bucket, as specified below.
- Ordered arrays keep producer order: argv, event indices, proof steps,
  arguments and initialization order. They are never sorted.
- `EncodeCanonical` strict-scans its marshaled value before canonicalizing it.
  A raw JSON member with duplicate keys, floats or other noncanonical values
  is rejected rather than silently collapsed.

`DecodeBuildRequest`, `DecodeBuildAttestation`, `DecodeCensusRequest` and
`DecodeCensusCertificate` reject, in this order:

1. payloads over 128 KiB;
2. invalid UTF-8;
3. duplicate object members at any depth (case-folded, because Go's decoder
   would otherwise bind two spellings to one field);
4. nesting deeper than 32;
5. non-integer, noncanonical or out-of-range numbers;
6. unknown fields (including case aliases), trailing content and malformed
   JSON;
7. wrong variant body, missing required values, unknown closed codes,
   unsorted/repeated set rows and forbidden paths;
8. any byte difference from canonical re-encoding.

Malformed input is never canonicalized into acceptable evidence. Historical
canonicalizers are unchanged.

## Common identities

`ObservationIdentity` mirrors the existing full `ObservationKey` semantics as
fields, never as a NUL-separated internal key.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `run_id` | string | yes | acquisition run |
| `attempt` | integer | yes | positive attempt |
| `session_id` | string | yes | owning session |
| `role` | string | yes | owning role |
| `phase` | string | yes | owning phase, e.g. pass-one/pass-two |
| `tool` | string | yes | canonical tool id |
| `observation_id` | string | yes | role/session-local observation id |

`BranchKey` is the frozen branch identity. It carries fields rather than the
historical NUL-separated key and is sorted by
`(advisory_digest, affected_entry_index, affected_entry, target_identity,
profile_digest, branch, premise, subject)`.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `advisory_digest` | digest | yes | primary advisory bytes |
| `affected_entry` | string | yes, may be empty | original selector |
| `affected_entry_index` | integer | yes, >= 0 | original `affected[]` index |
| `target_identity` | string | yes | exact target |
| `profile_digest` | digest | yes | exact profile |
| `branch` | string | yes | frozen branch id |
| `premise` | enum | yes | closed premise kind |
| `subject` | string | yes | exact package/symbol/module subject |

`LookupKey` names one exact lookup. `kind` is one of `selected_module`,
`selected_module_path`, `package`, `rooted_owner_declared`,
`rooted_owner_effective`, `selected_file`. `key` is a canonical module path,
import path or portable relative file path. `package` is required only for
`selected_file` and omitted otherwise.

The shared table-key projection is the single key for every table except
`selected_files`, where it is `(package, key)`. Lookup rows, table row helpers,
opening ordering and residual ordering all use this same projection; lookup
rows sort by `(kind, projection)`, not by the row's versions, origin or digest.
The selected-file projection ensures equal relative paths in different
packages remain distinct.

`Residual` is `(reason, scope, missing_measurement)`:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `reason` | enum | yes | closed residual reason |
| `scope` | object | yes | exactly one of `branch`, `lookup`, `unit`, `site`, `root` |
| `missing_measurement` | enum | yes | closed missing measurement |

No stdout, stderr, subprocess text or free-form error message is allowed.
Residuals are sorted by `(reason, scope identity, missing_measurement)`. A
lookup scope uses the full shared projection, including `package` for
`selected_file`; two same-path residuals in different packages are distinct.

## `BuildRequest`

Top-level fields:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema` | string | yes | `rooted-build-request.v1` |
| `variant` | enum | yes | `operation` or `launcher` |
| `observation` | `ObservationIdentity` | yes | full producing observation |
| `policy_epoch` | string | yes | measurement policy epoch |
| `case` | object | yes | finding/input/content/revision/scope/target/profile |
| `configuration` | object | yes | policy digest and mode |
| `root` | object | yes | root kind, module root, literal entrypoint, import path, release-only recipe |
| `build` | object | yes | expected build identities and every graph-changing input |
| `inputs` | object | yes | advisory material, affected indices, branch universe, serviced keys, lookup keys |
| `operation` | object | exactly one variant body | `requirement_hashes` |
| `launcher` | object | exactly one variant body | `authority_digest`, `catalogue_digest` |

The wrong body is rejected when the variant does not match.

`case` fields: `finding_id`, `input_digest`, `content_digest`, `revision`,
`prepared_scope_digest`, `target_identity` and `profile_digest`; all required;
digests use the canonical digest form.

`configuration` contains `digest` (required canonical digest) and `mode`
(required closed mode).

`root` fields: `kind` (`release-main` or `library-root`), `module_root`
(portable relative path, literal `.` allowed), `entrypoint` (literal `.` or a
`./`-relative package root such as `./middleware`; wildcards are forbidden and
a path ending in `.go` is rejected as source-file mode), `import_path`
(canonical import path) and `recipe`. `recipe` is mandatory for `release-main`
and forbidden for `library-root`; it contains relative `path` and canonical
`digest`.

`build` fields:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `measured_identity`, `effective_identity` | digest | yes | expected measured/effective build identities |
| `toolchain` | `{version,digest}` | yes | exact Go distribution pin |
| `goos`, `goarch` | lowercase string | yes | pinned platform |
| `tags` | sorted unique string set | yes | build tags; `[]` allowed |
| `platform_features` | sorted unique string set | yes | platform features; `[]` allowed |
| `cgo` | `"0"` or `"1"` | yes | CGO setting |
| `module_mode` | `readonly`, `mod` or `vendor` | yes | module mode |
| `workspace_mode` | `off` or `on` | yes | workspace mode |
| `vendor_mode` | `off` or `vendor` | yes | vendor mode |
| `overlay_policy` | `none` | yes | only no-overlay policy is frozen |
| `replacements` | sorted unique rows | yes | declared/effective coordinates and authenticated material |
| `language` | object | yes | go version, sorted experiments, source-selection semantics |
| `package_argv`, `module_argv` | ordered nonempty strings | yes | exact go-list argv; never sorted |

`package_argv` is the reviewed grammar

```
list -deps -json [-mod=readonly|mod|vendor] [-tags <tag,...>|-tags=<tag,...>] <package-selector>
```

and `module_argv` is

```
list -m -json [-mod=readonly|mod|vendor] [-tags <tag,...>|-tags=<tag,...>] all
```

The fixed flags occur in that order. A tag list is nonempty, sorted, unique,
and each tag contains only letters, digits, `_`, `.` and `-`. A package
selector is `.`, a `./`-relative package root, or a canonical import path;
`all`, `std`, `cmd`, `@` selectors, wildcard `...` selectors, and selectors
ending in `.go` are not reviewed package selectors. `-overlay` and `-modfile`
are not in the grammar;
`overlay_policy` is frozen to `none`. The exact reviewed argv still keeps its
order and is never sorted.

The launcher command is private. The wire carries only
`configuration.command_digest`, a lowercase SHA-256 digest. The digest preimage
is exactly:

```
ASCII "rooted-launcher-command.v1" || 0x00 ||
EncodeCanonical(private ordered argv array of strings)
```

The private argv is the complete ordered command list including `argv[0]`.
`EncodeCanonical` renders it as the canonical JSON array of strings, so
argument boundaries and order are preserved and independent encoders use the
same string escaping as every other wire value. `argv` must be nonempty,
`argv[0]` must be nonempty, and every argument must be valid UTF-8. The helper
`LauncherCommandDigest(argv)` computes this identity. No executable, flag,
positional argument or credential is serialized, and a raw `command` member is
unknown and rejected. The digest binds exact command identity for
`SOURCE_ARGUMENT_SELECTION`, while the acquisition must report an
unavailable/gap result for a run whose command cannot be represented without
raw private bytes. The enclosing `configuration.digest` continues to bind the
full configuration identity.

`Replacement` fields: `declared_path`, `declared_version`, `effective_path`,
`effective_version`, and optional `local_directory` plus `local_tree_digest`
(both or neither). Effective values are module identities, never an absolute
directory substituted for a module path.

`language` fields: `go_version`, `experiments` (sorted unique string set,
`[]` allowed), `source_selection` (`go_directive` or `reviewed`).

`inputs` fields: `advisory_digest`, `reviewed_material_digests` (sorted unique
digest set), `affected_indices` (sorted unique non-negative integers),
`branch_universe` (sorted unique `BranchKey` set), `serviced_keys`
(sorted unique set, every row in the universe), `lookup_keys` (sorted unique
set). Each set may be empty, but must be `[]`, not `null`; an empty set is an
explicit frozen empty set, never a wildcard.

## `BuildAttestation`

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema` | string | yes | `rooted-build-attestation.v1` |
| `variant` | enum | yes | equals `statement.variant` |
| `statement` | object | yes | signed selection statement |
| `signature` | 128 lowercase hex | yes | Ed25519 over the domain-separated canonical statement |
| `openings` | array | yes | canonical openings; empty `[]` for a gap |

`statement` fields: `variant`, `request_digest` (digest of the exact canonical
request), `observation` (full pass-one identity), `trust_epoch`, `key_id`,
`semantics` (`go-rooted-selection.v1`), `measured_build_digest`,
`input_digest`, `outcome` (`complete` or `gap`), and exactly one of
`complete`/`gap`.

`complete` carries:

- `tables`: `selected_modules`, `selected_module_paths`, `packages`,
  `selected_files`, `rooted_owners_declared`, `rooted_owners_effective`;
- `stdlib`: selected `build_identity` plus private `stream` digest/size;
- `package_stream`, `module_stream`: private raw stream digest/size.

Every table entry is `{table, root, count}`. `table` must equal the containing
table name; `root` is a SHA-256 table root with its own domain; `count` is the
complete row count, including rows with no requested opening.

`gap` carries a nonempty sorted `residuals` array. A gap has no complete body
and no openings. There is no serialized exclusion flag.

`openings` are `TableOpening` rows sorted by table and the shared table key.
A pass-one attestation may carry only row tables: `selected_modules`,
`selected_module_paths`, `packages`, `selected_files`,
`rooted_owners_declared` and `rooted_owners_effective`. Event-bucket openings
are pass-two only.

Row-table openings carry a nonempty `key`; `selected_files` also carries the
exact `package`. The key is validated by its table: module path for
`selected_modules`, `selected_module_paths` and both owner indexes, import path
for `packages`, and portable relative path for `selected_files`. No absolute
or host path can appear as an opening key. A leaf carries exactly one of
`module`, `module_path`, `package`, `file`, `owner` or `event`, matching the
table.

- `membership`: exactly one leaf, proving the key is present.
- `nonmembership`: zero leaves for an empty table, one leaf for a miss before
  the first row or after the last row, or two adjacent leaves for an exact
  between-rows boundary. Three or more leaves are rejected.
- `complete`: only for `root_events` and `unit_events`; see
  `CensusCertificate`.

`paths` is `[][]string`: exactly one authentication path per leaf for every
nonempty row opening, ordered the same as `leaves`. A path contains one
lowercase fixed-width SHA-256 sibling digest per tree level, ordered from the
leaf to the root; no direction bit is supplied. The signed table count comes
from the containing pass-one table commitment, or from the exact signed
root/unit `events` commitment in a census certificate. Path length is derived
as the number of levels reached by recursively splitting the subtree at the
largest power of two strictly below its size:

- a zero-leaf table has no paths and authenticates its table-specific empty
  root;
- a one-leaf table has one empty path for its leaf;
- for a subtree with more than one leaf, the split is the largest power of two
  strictly below the subtree size; the left subtree covers that split and the
  right subtree covers the remainder.

Thus a leaf's orientation at each level and its path length are functions of
its verified position and the signed count; they are never reconstructed from
a caller-supplied direction. Positions must lie in `[0, count)`. A row opening
with a missing path, an extra path, a wrong-length path or a malformed digest
is rejected. Cryptographic reordering is rejected by verifying the
reconstructed tree hash against the signed table root. A row opening's leaves
are sorted by unique position. `null` leaves are rejected; an explicit empty
boundary is `[]`; an empty nonmembership boundary may omit `paths` or carry
`[]`.

Row schemas:

- `module_path`: `path_index` and `path`.
- `module`: `path_index`, `path`, optional `version`, `main`, optional
  `mod_only`, optional `declared_path`/`declared_version`, `effective_path`,
  optional `effective_version`, `go_mod_digest`, optional
  `zip_digest`/`dir_digest`. A main module has no version, ZIP, directory or
  mod-only identity; a dependency has a version and an authenticated ZIP or
  directory identity. A dependency that the build list selects but that owns
  no selected package may instead set `mod_only: true` and carry only
  `go_mod_digest`; the producer must not set it for a package-owning module,
  and such a row must not carry `zip_digest` or `dir_digest`. The mod-only
  `go_mod_digest` is SHA-256 over the exact `.mod` bytes. When release `go.sum`
  carries a go.mod checksum, those bytes must match its `dirhash.Hash1` value.
  When `go.sum` has no go.mod checksum (a graph-only module the release build
  never downloads), the bytes must instead match the independently pinned
  `ModuleStore` verified tree manifest; a present but mismatched checksum is
  rejected, never ignored. The wire decoder validates only the row shape: it
  does not see the package table or measurement inputs and cannot enforce
  these producer-side conditions.
- `package`: `import_path`, `owner`, `name`, `standard`. Standard packages use
  owner `std`.
- `file`: `package`, `origin` (`workspace`, `module`, `local_replace`,
  `stdlib`, `embed`), portable relative `path`, `digest`, non-negative `size`.
- `owner`: `module_path`, sorted unique `packages`
  (`import_path`, `name`) and nonempty sorted unique `coordinates`
  (`declared`, `path`, optional `version`).
- `event`: non-negative `index`, closed `kind`, exactly one operand matching
  the kind.

## `CensusRequest`

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema` | string | yes | `rooted-census-request.v1` |
| `variant` | enum | yes | equals the body variant |
| `observation` | `ObservationIdentity` | yes | exact pass-two identity |
| `build_request_digest` | digest | yes | pass-one request |
| `case_digest` | digest | yes | same frozen case |
| `pass_one_observation` | `ObservationIdentity` | yes | full pass-one observation key |
| `pass_one_envelope_digest` | digest | yes | canonical pass-one envelope |
| `pass_one_statement_digest` | digest | yes | signed pass-one statement |
| `batch` | object | yes | frozen batch and key set |
| `operation` | object | exactly one body | requirement hashes and declared selectors |
| `launcher` | object | exactly one body | reviewed authority, catalogue, authorized branches, configuration |

`batch` fields: `digest`, `serviced_keys` (sorted unique `BranchKey` set),
`lookup_keys` (sorted unique set), `affected_indices` (sorted unique
non-negative integers). Empty batch sets are explicit `[]` sets.

`operation` fields: `requirement_hashes` (sorted unique string set; `[]`
allowed) and `selectors` (sorted unique rows sorted by
`(package, receiver, pointer, member)`; `[]` allowed). A selector is
`{package, receiver, pointer, member}`; `pointer` is always present and
distinguishes value and pointer receivers.

`launcher` fields: `authority_digest`, `catalogue_digest`, `catalogue`,
`authorized_branches`, `configuration`.

- `catalogue` is sorted unique by
  `(package, receiver, pointer, member)`; `[]` is the explicit empty reviewed
  catalogue.
- `authorized_branches` is sorted unique and exactly equal to
  `batch.serviced_keys`.
- `configuration` is `{mode, digest, command_digest?}`. `command_digest` is
  the SHA-256 digest of the private exact command bytes; no command token,
  executable, flag, positional argument or credential is serialized. A raw
  `command` member is unknown and rejected. `SOURCE_DEFAULTS_ONLY` requires
  `command_digest` to be absent; `SOURCE_ARGUMENT_SELECTION` requires a valid
  nonempty digest. This gives argument selection its own configuration
  identity and prevents borrowing defaults-only evidence. A launcher run whose
  private command cannot be represented without raw bytes is an unavailable
  gap, never a fallback to serialized command text.

## `CensusCertificate`

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema` | string | yes | `rooted-census-certificate.v1` |
| `variant` | enum | yes | equals the signed fact statement variant |
| `fact_statement` | object | yes | `statement` plus its `signature` |
| `openings` | array | yes | complete event-bucket openings; empty `[]` allowed |
| `proof` | object | yes | untrusted proof `{rules, steps}` |
| `residuals` | array | yes | sorted unique typed residuals; empty `[]` allowed |

`fact_statement.statement` fields: `variant`, `request_digest`,
`pass_one_statement_digest`, `pass_one_envelope_digest`, `producing_call`
(`observation` plus `call_id`), `trust_epoch`, `key_id`, `normalization`
(`go-rooted-facts.v1`), `roots`, `units`, `selected_files`.

- `roots` is sorted unique by the full root identity. A root is
  `{kind, package, symbol, optional receiver, optional entrypoint,
  file: {path, digest}, declaration_span}` with `kind` one of `initializer`,
  `entry`, `api`. `file` and `declaration_span` are mandatory; the file is the
  selected declaration file and `declaration_span` is nonempty and
  file-relative. The root ordering therefore includes the file path and
  digest, so same-offset `init` declarations in different files remain
  distinct; `receiver` distinguishes same-named API methods on different
  receiver types, and the declaration span keeps multiple `init` declarations
  in one file distinct. The root ordering tuple is `(kind, package, symbol,
  receiver, entrypoint, file path, file digest, declaration start, declaration
  end)`, encoded with NUL separators.
- Each root commitment is `{root, events}` where `events` is a table
  commitment with table `root_events`.
- `units` is sorted unique by the full unit identity. A unit binds `kind`
  (`unit` or `site`), package, owner, selected file `{path, digest}`, exact
  declaration `{symbol, span}`, optional `site_span`, optional receiver and
  call kind. A `site` requires a nonempty `site_span`; a `unit` must omit it.
  The declaration span and site span are separate, so two calls in one
  declaration remain distinct. Each unit commitment's `events` table is
  `unit_events`. The one exact ordering rule is the numeric tuple `(kind,
  package, owner, file.path, file.digest, declaration.symbol,
  declaration.start, declaration.end, site.start, site.end, receiver,
  call.kind)`: string components compare bytewise and integer components
  compare numerically. An absent `site_span` uses `-1,-1`, never a missing or
  empty comparison. Decimal string keys and NUL-separated keys are not
  ordering authorities; they are identity/map keys only.
- `selected_files` is a sorted unique `{path, digest}` set.

A census opening is a `complete` event bucket, not a membership or
nonmembership opening. It names exactly one root or unit (never both) and
omits `key`/`package`. Its `leaves` are either `[]` for an explicit empty
bucket, or ordered leaves with positions `0..n-1`; each leaf's
`event.index` must equal its position. The bucket must carry exactly the
`events.count` rows of its signed commitment, so a selected subset cannot
claim completeness. At most one complete opening may name a given root or
unit. Census certificates cannot carry pass-one row-table openings;
selected-file facts are already in the signed statement.

A complete event bucket can be fully recomputed from its leaves, so `paths`
may be omitted or `[]`; there is no need to spend proof bytes on redundant
sibling digests. If `paths` is present, it must carry exactly one exact
leaf-to-root path per leaf with the shape and length derived from that leaf's
position and the signed count. Missing, extra, wrong-length, malformed or
reordered supplied paths are rejected; the verifier also checks any supplied
path against the tree reconstructed from all leaves.

`proof.steps` is ordered and never sorted. Each step carries exactly one body
matching `kind`:

| Step kind | Body |
|---|---|
| `root_state` | root identity and `reachable`/`disabled`/`unknown` state |
| `successor` | from/to unit, edge kind |
| `call` | site, callee symbol, return unit, call kind |
| `join` | unit and sorted unique incoming `(unit,state)` rows |
| `checked_false_cut` | closed rule, exact branch edge, `ValueRef`, typed initialization/write sources resolved from signed events, sorted reaching writes/aliases/invalidations, profile digest |
| `summary` | `exact_code` rule, summary digest, exact selected code file/span/symbol, complete effects |

Summary effects must account for callbacks, returns, writes, escapes and
subject entry. Empty effect arrays are `[]`; they are still present. An
unsupported transfer is an explicit event with a closed reason; it is never an
omitted event. Event kinds cover root/initializer, control-flow successor,
call, dispatch, callable binding, callback registration/execution, scheduling
with captured versus later reads, writes, escapes, invalidations and
unsupported transfers.

### Typed signed values

Guard truth is carried only by these closed typed rows:

- `TypedValue` is `{kind, boolean?, string_digest?, integer?}`. `kind` is
  `boolean`, `string` or `integer`, and exactly the corresponding member is
  present; pointers make `false` and `0` explicit. A string fact carries only
  the SHA-256 digest of the normalized private string bytes, never the bytes
  themselves; `string_digest` must be lowercase fixed-width hex. Equality and
  constant checks compare digests, and no arbitrary proof literal enters the
  portable package. `integer` is a canonical signed 64-bit decimal integer.
- `ValueSource` is `{kind, literal?, source?}`. `kind` is `literal`, `copy`,
  `negate` or `unknown`. `literal` requires only `literal: TypedValue`;
  `copy` and `negate` require only `source: ValueRef`; `unknown` requires
  neither and blocks a constant cut.
- `ValueTransfer` is `{target: ValueRef, source: ValueSource}`. Root
  initialization is an ordered `[]ValueTransfer`, never sorted.
- `ValueOperand` is `{value: ValueRef, negated: boolean}`. The member
  `negated` is always present and records whether the branch consumed the
  value's negation; the successor edge kind still supplies branch polarity.
- A write event carries a required `value: ValueSource`. An unknown written
  value is the explicit `{kind: "unknown"}` source, not an omitted member.

### Signed event bodies

`EventRow` carries `index`, `kind` and exactly one of the JSON members in the
table below. `ValueRef` is `{unit, symbol, optional field}` and `SymbolRef` is
`{package, optional receiver, pointer, member}`. The nested `UnitID` and
`RootIdentity` shapes above apply unchanged. For `root_initializer`, the
operand body is the value of `event.root`; it is a `RootEvent` object, not a
bare `RootIdentity`.

| Event kind | `EventRow` member | Operand body | Set ordering |
|---|---|---|---|
| `root_initializer` | `root` | `{root: RootIdentity, initialization: [ValueTransfer]}`; initialization is ordered and may be `[]`. | none; transfers are ordered |
| `control_flow_successor` | `successor` | `{to: UnitID, edge: EdgeKind, predicate?: ValueOperand}`. `predicate` is required exactly for `branch_true`/`branch_false`; it has exact members `value` and `negated`. | none |
| `call` | `call` | `{callee: SymbolRef, return_to: UnitID, kind: CallKind, arguments: [ValueRef], formal_slots: [FormalSlot]}`; arguments are ordered and may be `[]`; formal slots are ordered and map every argument. | none; arguments and formal slots are ordered |
| `dispatch` | `dispatch` | `{method: string, targets: [SymbolRef], arguments: [ValueRef], formal_slots: [FormalSlot]}`; targets are nonempty; arguments are ordered and may be `[]`; formal slots map every argument to every target. | targets sorted unique by `(package, receiver, pointer, member)`, pointer false before true |
| `callable_binding` | `callable` | `{value: ValueRef, target: SymbolRef}`. | none |
| `callback_registration`, `callback_execution` | `callback` | `{registration: UnitID, value: ValueRef, target: UnitID, arguments: [ValueRef], formal_slots: [FormalSlot]}`; arguments are ordered and may be `[]`; formal slots map every argument. | none; arguments and formal slots are ordered |
| `schedule` | `schedule` | `{mode: "go" / "defer", call: UnitID, captured_reads: [ValueRef], later_reads: [ValueRef]}`; both arrays may be `[]`. | each read set sorted unique by `(full unit identity, symbol, field)` |
| `write` | `write` | `{target: ValueRef, kind: WriteKind, value: ValueSource}`; `value` is required. | none |
| `escape` | `escape` | `{value: ValueRef, destination: EscapeDestination}`. | none |
| `invalidation` | `invalidation` | `{value: ValueRef, reason: InvalidationReason}`. | none |
| `unsupported_transfer` | `unsupported` | `{reason: UnsupportedReason}`. | none |

`FormalSlot` is exactly `{source: ValueRef, target: UnitID, slot: integer,
destination: ValueRef}`. `source` must equal the event argument being mapped;
`target` is the exact declared function `UnitID` whose formal parameter
receives it; `slot` is its zero-based formal index; `destination` is the exact
`ValueRef` inside that target unit that a callee guard reads, such as
`{unit: target, symbol: "enabled"}`. A destination whose unit is not the
`target` unit is rejected. Within one target, each `destination` `ValueRef`
may appear at most once: two different slots must not bind the same destination
to different values. The repeated source and explicit destination make the
mapping unambiguous even when argument values are equal.

For `call` and `callback`, there is exactly one slot per ordered argument, in
argument order. For `dispatch`, `formal_slots` is the complete cross product of
arguments and possible targets in argument-major order: all targets for
argument 0 in sorted target order, then all targets for argument 1, and so on.
Its length is `len(arguments) * len(targets)`; a source repeated across
different targets is intentional. A missing target, an extra row, a source
that does not match its argument or a duplicate `(target, slot)` pair is
rejected. For `call`, every target must match the callee package, receiver and
declaration symbol; for `dispatch`, every row's target must match the target
at its position; for `callback`, every target must be the callback's exact
`target` unit.

The full unit identity used by the schedule read sort is `{kind, package,
owner, file: {path, digest}, declaration: {symbol, span}, optional site_span,
optional receiver, call_kind}`. All required event arrays are present even
when empty (`[]`), never `null`.

The signed successor predicate, typed root initialization transfers, typed
written values and call/dispatch/callback argument transfers are the
authenticated facts a checked false cut or call proof may reference. The
untrusted `checked_false_cut` row cannot itself supply predicate polarity,
initialization or argument values.

The authority signs facts only. It does not sign the producer's `proof`,
openings, omissions, outcome or a verdict. No verdict or authoritative display
field is present on the wire.

## Derived results (not wire fields)

`NO_INVOCATION_ROUTE`, `COMPLETE_EMPTY` and `ALL_DISABLED` are derived by the
checker. They are not serialized claims. A possible invocation cannot supply a
blocker, and a possible or unknown route cannot discharge `ALL_DISABLED`.

## Closed vocabularies

- premise: `REACHABILITY`, `PRODUCT_USE`, `SERVER_ROLE`, `OPERATION`,
  `LAUNCHER_CENSUS`, `RELEASE_CLOSURE`, `CONFIGURATION`,
  `ENTRY_APPLICABILITY`.
- configuration mode: `SOURCE_DEFAULTS_ONLY`, `SOURCE_ARGUMENT_SELECTION`.
- build root: `release-main`, `library-root`.
- origin: `workspace`, `module`, `local_replace`, `stdlib`, `embed`.
- opening kind: `membership`, `nonmembership`, `complete`.
- call kind: `none`, `static`, `method`, `interface`, `function_value`,
  `reflect`, `callback`, `return`, `unknown`.
- edge: `branch_true`, `branch_false`, `unconditional`, `panic`, `defer`,
  `go`, `return`.
- event: `root_initializer`, `control_flow_successor`, `call`, `dispatch`,
  `callable_binding`, `callback_registration`, `callback_execution`,
  `schedule`, `write`, `escape`, `invalidation`, `unsupported_transfer`.
- schedule mode: `go`, `defer`.
- typed value kind: `boolean`, `string`, `integer`.
- value source kind: `literal`, `copy`, `negate`, `unknown`.
- write kind: `direct`, `field`, `global`, `pointer`, `unknown`.
- escape destination: `heap`, `global`, `call`, `return`, `unknown`.
- invalidation: `write`, `alias`, `unknown`.
- unsupported: `reflection`, `native`, `plugin`, `dynamic_dispatch`,
  `unresolved_callback`, `unknown_writer`, `unknown_guard`,
  `unsupported_transfer`.
- proof step: `root_state`, `successor`, `call`, `join`,
  `checked_false_cut`, `summary`.
- false-cut rule: `constant_value`, `no_reaching_write`,
  `profile_disabled`, `invalidated_value`, `checked_join`.
- reach state: `reachable`, `disabled`, `unknown`.
- residual reason: `incomplete_package_stream`, `incomplete_module_stream`,
  `unsupported_selection`, `unsupported_effects`, `unsupported_transfer`,
  `unavailable_pinned_inputs`, `unknown_dispatch`, `unknown_writers`,
  `unknown_guards`, `interrupted`, `live_limit`, `wire_limit`,
  `unavailable_census`.
- missing measurement: `package_stream`, `module_stream`, `pinned_input`,
  `dispatch`, `writer`, `guard`, `census`, `proof`, `selection`, `effects`,
  `transfer`, `completion`.

## Table commitments and trust verification

`CommitBuildTables` sorts each named pass-one table by its unique shared table
key, validates every row, and commits the complete table. Leaf positions are
the sorted indices; the count includes rows for which no lookup is requested.
`CommitEventBucket` commits every indexed event in a root or unit bucket; it
rejects non-contiguous or duplicate event indices. One signed table count is
bounded at `2^24` leaves so path arithmetic, depth and verification work stay
finite; larger counts are rejected by the wire decoder, and path-length
derivation errors are rejected rather than treated as zero depth.

The commitment encoding is fixed:

- leaf: SHA-256 of ASCII `rooted-table-leaf.v1`, NUL, table ID, NUL, canonical
  decimal leaf index, NUL, canonical row bytes;
- node: SHA-256 of ASCII `rooted-table-node.v1`, NUL, the 32-byte left child
  digest, then the 32-byte right child digest;
- nonempty root: SHA-256 of ASCII `rooted-table-root.v1`, NUL, table ID, NUL,
  the canonical decimal complete count, NUL, the 32-byte tree hash;
- empty root: SHA-256 of ASCII `rooted-table-empty.v1`, NUL, table ID.

The tree shape is the one specified for `paths`: zero leaves use the empty
root, one leaf uses its leaf hash directly, and larger subtrees split at the
largest power of two strictly below the subtree size. An opening leaf is
verified by recomputing its leaf hash, folding the supplied sibling digests in
the orientation derived from the leaf position and signed count, and comparing
the reconstructed root with the signed `TableCommitment.root`. Missing, extra,
wrong-length or malformed paths are rejected. An inner path must be a JSON
array; `paths: [null]` is not a canonical empty path. A complete event bucket
is verified by recomputing every leaf; a selected subset can never
authenticate a complete bucket, and any supplied complete-bucket paths must
equal the exact derived paths.

Every signed pass-one table commitment is checked, including tables with no
requested lookup. A zero-count table must carry its table-specific empty root,
and a nonempty table must not carry the empty root.

`OpenLookup` produces the exact membership or nonmembership opening for one
key and complete table set. Membership uses one leaf. Nonmembership uses no
leaves for the authenticated empty table, one first/last boundary leaf, or two
adjacent leaves bracketing the missing key. `VerifyLookup` also checks the
row-key projection, boundary ordering and the signed table/count, so a row
from another table or index cannot be replayed.

### Trust policy `rooted-measurement-trust.v1`

The trust policy is canonical JSON loaded by the verifier from its own
configuration source, never from an attestation, receipt or environment field
controlled by the measured run:

```json
{"epochs":[{"epoch":"...","key_id":"...","normalization":"go-rooted-selection.v1","public_key":"<64 lowercase hex>","statement_kind":"build-selection"}],"proof_rules":["rooted-census-rules.v1"],"schema":"rooted-measurement-trust.v1"}
```

Epoch rows are sorted unique by `(epoch, key_id, statement_kind,
normalization, public_key)`. `statement_kind` is `build-selection` or
`census-facts`; the normalization is closed to the matching
`go-rooted-selection.v1` or `go-rooted-facts.v1` version. A key ID may not be
bound to two public keys. `proof_rules` is a sorted unique set of accepted
census proof-rule versions; v1 accepts only `rooted-census-rules.v1`, and any
`census-facts` epoch requires it. The set may be empty for a build-only
policy. There is no issuance, expiry or current-time field: listed historical
epochs stay accepted until an operator supplies a revised policy, and the
verifier never infers freshness from a signature or consults a clock.

Domain-separated inputs are the ASCII label, one NUL byte, then the canonical
bytes. The labels are `rooted-build-request.v1` for the request digest,
`rooted-build-statement.v1` for the signed pass-one statement,
`rooted-build-proof.v1` for the canonical opening-set identity,
`rooted-census-request.v1` and `rooted-census-facts.v1` for the pass-two
equivalents, `rooted-census-batch.v1` for the frozen pass-two batch body
excluding its own digest field, `rooted-census-scope.v1` for the complete
pass-two variant body (batch plus exact operation selectors or launcher
catalogue/configuration), and the four table labels above for commitment
nodes. The
envelope transport join is the plain SHA-256 of the accepted canonical
envelope bytes; it is not a trust anchor.

`VerifyBuildAttestation` strictly decodes the envelope and requires: the full
independently expected request digest; the expected variant and full
observation identity; the expected policy epoch; the expected measured build
and case input identities; an epoch/key/statement-kind/normalization scope
authorized by the policy; a valid Ed25519 signature over the domain-separated
canonical statement; and, for a complete outcome, exactly one authenticated
opening for every request lookup key with no missing, additional or duplicated
query. A signed gap verifies only as a gap: it exposes its typed residuals and
no successful linkage lookup. The opaque `VerifiedBuild` cannot be constructed
by a caller and its lookup results are populated only after the commitment and
coverage checks pass. `Lookup`, `Lookups` and `Residuals` return detached
copies, including nested owner/coordinate slices and residual scope pointers,
so a caller cannot mutate authenticated evidence and observe the change
through a later call.

### Pass-two census fact verification

`VerifyCensusFacts` strictly decodes `CensusCertificate` and requires:

- canonical request/certificate bytes decoded under the census wire ceiling
  (`1 MiB` hard), not the pass-one `128 KiB` ceiling; the acquisition policy
  still applies the `128 KiB` soft certificate threshold and the remaining
  reservation, and refusal is never a size-based trim;
- the exact canonical pass-two request digest, the expected variant, and both
  the expected and signed full producing `CallIdentity`, including the
  pass-two observation identity;
- an independently verified **complete** pass-one build for the same variant,
  with the expected pass-one request, statement, envelope and observation
  digests, and the signed fact statement's pass-one statement/envelope
  digests equal to that build; the signed census trust epoch equals the
  verified build epoch;
- a key authorized for the signed epoch under `census-facts` and
  `go-rooted-facts.v1`, an accepted proof-rule version, and a valid Ed25519
  signature over `rooted-census-facts.v1` NUL canonical statement;
- every signed root/unit event commitment well formed: bounded count, exact
  matching table, the table-specific empty root exactly when the count is
  zero, and no empty root for a nonempty count;
- every supplied opening a `complete` root/unit event bucket naming exactly
  one signed commitment. The bucket is recomputed over all of its indexed
  leaves against the signed `(table, root, count)` before any event is
  exposed. Supplied paths, when present, must equal the exact derived
  leaf-to-root paths. An opening that names no signed commitment, a partial
  bucket, a duplicated bucket or a changed event is rejected;
- internally consistent package/file/owner identities: every root, unit and
  identity embedded in an opened event row — root initializers, successor
  targets, call and return units, formal slots, scheduling and value
  references — is in the signed `selected_files` binding, one package has one
  owner and one digest per relative path, and every exact pass-one lookup
  agrees. A membership package, selected-file or effective-owner row must not
  contradict a signed fact, and a nonmembership row must not be contradicted
  by one. Only `rooted_owner_effective` rows assert effective package
  ownership; `rooted_owner_declared` rows are keyed by the declared module
  path and may legitimately omit a package whose effective owner is a
  replacement.

The `selected_files` set binds the file identities the facts may use; it is
not a new pass-one inclusion proof. The worker that produced the facts
verifies the full private join between that set and the retained pass-one
selection. Openings and proof steps remain untrusted: they choose which
authenticated buckets to expose, but cannot add facts, change the inventory
or make a selected subset authenticate a complete bucket.
`VerifiedCensusFacts` exposes detached copies of the authenticated inventory
and completed buckets only; it carries no residuals, admitted findings or
outcome.

The private worker retains one immutable pass-one selection only after a
complete signed envelope exists. The selection is single-use, expires at the
attempt deadline, and is cleared on shutdown or after the pass-two attempt
(including a refused attempt). A later pass-one measurement does not rearm a
closed census attempt. Pass two re-reads only the pinned selected files,
rechecks their retained digest and size, and never reruns package/module
selection or `go list`. Its request must match the independently provisioned
pass-two observation/call identity, case digest, canonical batch digest and
complete scope digest; the census statement is signed under the separately
authorized `census-facts` key before any opening or proof step is chosen.


## Case pins and acquisition version dispatch

`PrepareRootedCasePins` derives one `rooted-build-request.v1` from
independently prepared case material only: the verified Stage 0 target,
profile, release scope/binding, requirement binding, exact primary advisory
bytes and reviewed supplemental bytes. It never reads a probe response, an
interim finding, a tool status or an admission set. The same input produces the
same canonical request bytes. The pin also freezes the pass-two batch inputs
(serviced branch keys, lookup keys, original affected indices, requirement
hashes/selectors or reviewed launcher authority); it does not issue a pass-two
call or admit a fact.

Derivation rules:

- the stored requirement binding is recomputed from the independent finding
  identity, the archived advisory bytes, the reviewed descriptors, the
  independent reviewed supplemental relation list and the exact supplemental
  records; a mismatch — including a rehashed binding that drops a sibling
  entry, a package residual or a supplemental relation — is refused before
  any plan, universe or lookup is derived;
- the effective build identity is derived once from the prepared release
  target; a planned value that disagrees is a foreign build and is refused
  before the prepared scope digest or batch is built;
- branch values must match one closed structural form: `affected[N]`,
  `entry:affected[N]`, `affected[N]:import[M]`, `affected[N]:<subject>`, or a
  package identity used directly as a branch id. Subjects are canonical
  package/module identities with an optional symbol suffix; a multi-component
  subject must begin with a domain component. Whitespace, source punctuation,
  quotes, escaping components, absolute paths and host paths introduced
  through any separator (`/`, `@`, `:`, `\\`) or left trailing are refused,
  so `affected[0]@/home/...` and its separator variants cannot cross the
  wire. Arbitrary reviewed branch text that is not a portable identity is a
  typed gap, never serialized, and no display label is added to the wire;
- the branch universe is every exact plan key; a key without an original
  `affected[]` index is refused, never widened;
- selected-module, selected-module-path and both rooted-owner lookups are
  derived from every exact module-bearing original entry and from every
  independently pinned replacement mapping (both declared and effective
  aliases), and package lookups from the exact release-closure package
  premises;
- the operation variant services every eligible, independently grounded
  reviewed operation key; an evaluation status or producer payload never
  narrows it, and requirement hashes/keys stay distinct even when two entries
  name the same declared selector tuple (the wire selector set is unique);
- the launcher variant services the exact reviewed cohort derived by
  `deriveLauncherCensusCohort`; a missing or drifted authority refuses the
  attempt;
- the selected variant is the only one a request services; other obligations
  stay open;
- the pass-one observation uses the acquisition role and phase, a positive
  attempt, the canonical `rooted-build-attestation` tool id and a
  deterministic id allocated before dispatch;
- the case digest excludes the variant, attempt namespace and observation;
  the request digest includes all of them;
- an absent toolchain, policy epoch, revision, attempt, advisory byte,
  supplemental byte or replacement pin is an error, never a wildcard.

Acquisition and archive versions are selected before any payload is
interpreted. The frozen historical paths remain unchanged:

| Receipt | Archive | Family | Reader in this slice |
|---|---|---|---|
| `evidence-acquisition.v1` | none (archive-less) | legacy | historical v1 semantics |
| `evidence-acquisition.v2` | `observation-archive.v2` | legacy | historical v2 policy |
| `evidence-acquisition.v3` | `observation-archive.v2` | legacy | v3 rederivation |
| `evidence-acquisition.v4` | `acquisition-observation-archive.v2` | legacy | v4 full-key/source replay |
| `evidence-acquisition.v5` | `acquisition-observation-archive.v3` | staged rooted | reserved, not registered |

An unsupported receipt version is a hard refusal before the archive version is
examined. A receipt paired with another generation's archive is a hard
refusal, never reinterpreted or repaired. `EvidenceAcquisitionSchemaVersion`
stays `evidence-acquisition.v4` and `EvidenceAcquisition.SchemaValid` stays
closed to v1-v4: a v5 record is never accepted by a legacy reader, and a valid
attested envelope is never accepted as an observation archive or a legacy
inventory. The reserved `decision-package.v8` and `agent-manifest.v2` portable
publication versions are not registered with any writer, reader or replay path
in this slice. Rollback disables starting a new rooted capture; it does not
disable classification or reading a valid capture of either supported family.

## Golden fixtures

`internal/rootedproof/testdata` holds canonical bytes for both variants of all
four objects, plus a gap attestation. It also holds fixed signed operation and
launcher vectors, a fixed public-key policy and their expected request,
statement, envelope and proof-identity digests; no private signing key is
checked in. The four wire payload fixtures cover the literal release-main root
`.` and the library/API root `./middleware`, include no checkout source, and
are asserted byte-for-byte on round-trip. Row-table fixtures carry
leaf-to-root authentication path shapes sized from the signed table counts;
complete event-bucket fixtures carry every indexed leaf. The byte fixtures
assert the frozen shapes only; commitment arithmetic is exercised by the
generated signing and tamper tests.

The local commitment, opening, signature, trust and pass-two census fact
verifier in `internal/rootedproof` keeps the contract executable and performs
pure, filesystem-free checks against signed commitments. Deferred to later
tasks: normalized census production and the checker that derives outcomes.
Their wire rows are frozen here; their outcome behavior is not.

## Two-pass size policy

The new census acquisition policy uses a soft/hard threshold model. Soft
exceedance is a warning, not a change in evidence quality or authority; hard
exceedance refuses admission.

| Class | Soft | Hard |
|---|---:|---:|
| Sum of accepted two-pass envelopes | 256 KiB | 1 MiB per attempt, or the smaller remaining reservation |
| Canonical pass-two fact statement | 120 KiB | 960 KiB |
| Complete pass-two certificate | 128 KiB | 1 MiB, bounded by remaining reservation |
| Pass-one build statement/envelope/request | — | unchanged 120/128/128 KiB |
| Historical acquisition/source/census limits | — | unchanged |

Notices are source-free, recomputed from verified bytes, and never serialized
as a trusted flag. A soft-exceeded certificate is publishable/replayable if it
passes the same verification as any other certificate. Hard refusal names the
exact class and leaves no pass-two payload, reference, admission or byte
charge. Version selection precedes decoding: the certificate schema/policy is
chosen from the independently expected policy, never from the candidate.

# Nexum V3 Canonical Wire & Storage Contract

**Profile:** `nexum/v3` · **Wire Generation:** `3` · **Wire Schema:** `nexum.wire/v3` · **Store Schema:** `nexum.store/v3`

This document is the normative serialization, strict-decoding, and authenticated identity contract for Nexum Protocol Generation 3 (`WireGenerationV3 = 3`). It uses Go's standard `encoding/json` tooling with an explicit byte contract—no external serialization library is introduced.

> **Change policy:** Any change to the **meaning**, validation semantics, or canonical encoding of a signed field requires explicit wire review and updated golden vectors, even if the Go type does not change. Never reuse an existing signature domain for changed semantics.

---

## 1. Identifier Separation

Five identifiers are strictly separated and MUST NEVER be conflated:

| Identifier | Example | Governs |
|---|---|---|
| **Protocol Generation** | `3` (`WireGenerationV3`) | Active signed wire format & verifier semantics. Single active generation; no downgrade or negotiation. |
| **Wire Schema & Kind** | `nexum.wire/v3`, `accord_public_v3` | Exact JSON field set, byte limits, and authenticated context for one signed object kind. |
| **Task Attempt Generation** | `1, 2, ...` (`uint64`) | Monotonic claim attempt counter within a single task lease. |
| **Storage Profile Marker** | `nexum.store/v3` | On-disk/SQL namespace schema compatibility check (for rejection and diagnosis, never historical reader dispatch). |
| **Go Module / Provider Identity** | `github.com/WillBeebe/nexum/v3`, `nexum/he/mathbig-ref` | Build dependency version and HE backend identity/revision; independent of wire generation. |

---

### Stage reports and mixed-version deployments

`StageReport.work_outcome` is an optional **signed** field. When the caller leaves it unset, the report and its signing payload omit the key. This preserves the original v3.7.0 report bytes, including the order of the remaining fields. An omitted value makes no assertion about the worker's outcome; it is not a substitute for a completed terminal result or for the required witness decision.

When present, `work_outcome` follows `summary` and precedes `submitted_at` in canonical field order. Use a canonical nonempty `WorkOutcome` value. Only `completed` is consistent with acceptance when the report supplies an outcome. It does not itself authorize acceptance. Stage transitions, quorum review and terminal settlement still apply independently.

| Report sent | v3.7.0 strict reader | Updated reader |
|---|---|---|
| Key omitted | Original format | Original format |
| Key present with a valid outcome | Rejects unknown field | Checks the signed outcome and its consistency |

This is a wire extension **within** `nexum.wire/v3`, not automatic feature negotiation. Upgrade every reader of reports, transcripts, handoffs and stored bundles before enabling emission. In a mixed deployment, leave the stage report field unset; if the application requires an explicit signed outcome, defer that operation until all readers support it. Do not remove a field from a signed report or retry verification with a different payload. Retain updated readers for records already written with the field.

## 2. Canonical JSON Byte Profile

All V3 signed JSON payloads MUST conform to the following canonical encoding rules (enforced by `EncodeCanonicalJSON` and `DecodeStrictJSON` in `nex/wire_v3.go`):

1. **Character encoding:** Strictly valid UTF-8, no UTF-8 BOM (`0xEF 0xBB 0xBF`), no raw NUL (`0x00`), no unescaped ASCII control characters (`< 0x20`), no `\u0000` escapes, and no unpaired UTF-16 surrogates (`\uD800`–`\uDFFF`).
2. **Whitespace:** Zero insignificant whitespace in canonical encoded output (compact Go `encoding/json.Marshal` output). Strict decoding accepts RFC 8259 whitespace inside a single top-level JSON value, and rejects any non-whitespace trailing bytes.
3. **Field names and ordering:**
   - Struct fields serialize in exact Go struct declaration order using exact lowercase `snake_case` JSON tag names.
   - Map keys (where maps appear in legacy/policy fields) serialize in lexicographic UTF-8 byte order (Go `encoding/json` guarantee).
   - Strict decoding requires **exact case-sensitive key equality** (Go's default case-insensitive field matching is explicitly rejected).
   - **Duplicate keys** at any nesting level (including Unicode-escaped equivalents such as `"kind"` and `"\u006bind"`) are **hard-rejected** before struct unmarshaling.
   - **Unknown fields** at any nesting level are **hard-rejected**.
4. **Numeric widths and precision:**
   - All wire integers (`int`, `int64`, `uint32`, `uint64`, heights, weights, sequences, counts, timestamps) MUST be exact JSON integer tokens (no fractional part, no exponent, no leading zeros, no `-0`) within the IEEE-754 safe integer range:
     `[-9007199254740991, +9007199254740991]` (`[-(2^53 - 1), +(2^53 - 1)]`).
   - Timestamps MUST use Unix seconds (or Unix milliseconds, `< 2^41`); Unix nanoseconds (`~1.8e18 > 2^53 - 1`) are **forbidden** on the V3 wire because float64/JSON intermediaries silently corrupt them.
   - Floating-point fields (`Score`, `MinAverageScore` in `[0.0, 1.0]`) MUST be finite (`!NaN`, `!Inf`), canonicalize `-0.0` to `0`, and reject fractional/exponent values where integer fields are expected.
5. **Empty vs. absent values (`null` / `omitempty`):**
   - Optional fields tagged `omitempty` are omitted when zero/empty; empty slices canonicalize to omitted (`nil`), never `[]` unless required non-empty by the kind.
   - `null` is **rejected** for the root object, required nested structs, and non-pointer fields (no silent null-to-zero coercion).
6. **Byte encodings:**
   - `[]byte` fields (Ed25519 keys, signatures, Paillier moduli, ciphertexts, binary `NXOR\x01` proofs, Chaum-Pedersen shares) encode as standard RFC 4648 base64 with `=` padding (Go `encoding/json` convention).
   - SHA-256 digests (`*_digest`, `*_hash`, `*_id` hashes) encode as 64-character lowercase hexadecimal strings (`[0-9a-f]{64}`).
7. **Text and escaping:**
   - Go `encoding/json.Marshal` escaping applies (`<`, `>`, `&` as `\u003c`, `\u003e`, `\u0026`; `\u2028`, `\u2029` escaped; quotes and backslashes escaped).
   - Unchanged V3 cryptographic objects preserve their existing domain prefixes and length-framed SHA-256 hash constructions.
8. **Sets vs. sequences:**
   - **Sets** (e.g., `Participants`, `AuthorizedProposers`, `AuthorizedAttesters`, `Voters`, `DomainRoles`, `FrozenOptions`, `PublicAccordV3Ballot.Choices`, `EvidenceIDs`, `SuccessorSpecDigests`, `Artifacts`, `ArtifactRefs`, `DissentingWitnesses`, `ReviewingWitnesses`, `MissingWitnesses`) MUST be duplicate-free and sorted canonically (by ID / actor / option ID / slot / digest) prior to commitment/signing.
   - **Sequences** (e.g., `Proposals` ordered by monotonic `ProposalSeq`, `Stages` execution order, `Transitions` causal order, `StreamingWorkReport` checkpoints) preserve meaningful causal order and reject gaps or reorderings.
9. **Resource and transport bounds:**
   - Byte-length limits are enforced **before** JSON tokenization or allocation (`ErrWirePayloadTooLarge`).
   - Maximum nesting depth is `64` (`MaxWireNestingDepth`); maximum fields per JSON object is `4096` (`MaxWireObjectFields`).
   - Transport layers (such as MCP handlers receiving `map[string]any`) MUST pass signed JSON as a bounded opaque string/byte payload and decode it **exactly once** through Nexum's strict decoder at the first byte-preserving boundary—never re-marshal `map[string]any`.

---

## 3. Strict Rejection Matrix

Every V3 strict decoder (`Decode*Strict`) MUST fail closed without retrying another decoder when any of the following occur:

| Condition | Error Sentinel |
|---|---|
| Empty payload or `len(raw) > kindMaxBytes` | `ErrWireDecode` / `ErrWirePayloadTooLarge` |
| Invalid UTF-8, UTF-8 BOM, raw control byte, `\u0000`, unpaired UTF-16 surrogate | `ErrWireInvalidUTF8` |
| Duplicate object key (literal or Unicode-escaped) | `ErrWireDuplicateKey` |
| Unknown field or case-mismatched field name | `ErrWireUnknownField` |
| Any non-whitespace trailing byte or second JSON value | `ErrWireTrailingData` |
| Integer outside `[-(2^53-1), +(2^53-1)]`, `-0`, `NaN`/`Inf`, float for int field | `ErrWireUnsafeNumber` |
| JSON nesting depth `> 64` or object key count `> 4096` | `ErrWireDepthExceeded` |
| `null` for root or required struct | `ErrWireNullValue` |
| `wire_generation != 3` (including retired V2 `2` or unknown future `4`/`5`) | `ErrWireUnsupportedGeneration` |
| `wire_schema != "nexum.wire/v3"` | `ErrWireUnsupportedSchema` |
| `wire_kind` mismatch, missing body, >1 bodies, or nested V2 payload | `ErrWireKindMismatch` |

---

## 4. Normative Signed Object Tables

Each signed kind has one dedicated canonical encoder and one strict decoder (`nex/wire_v3.go` and domain files). No generalized schema engine is used.

### 4.1 `protocol_spec_v3` (`ProtocolSpecV3`)
| Property | Specification |
|---|---|
| **Owner** | Protocol initiator / task authority |
| **Authenticated Context** | `ProtocolV3SpecHashDomain` = `"nexum/protocol-v3/spec/v3\x00"` (SHA-256 of canonical JSON `{domain, spec}`) |
| **Explicit Binding** | `version = 3` (strict V3 entry points reject `version != 3`) |
| **Allowed Fields** | `version`, `protocol_id`, `nonce`, `purpose`, `participants`, `stages`, `transitions`, `review_policy` (`SoDValidator` is `json:"-"` and reconstructed from trusted context) |
| **Normalization** | Unique participant IDs & Ed25519 keys; unique stage IDs; DAG acyclicity + entry reachability; static worker/witness disjointness |
| **Max Sizes / Counts** | `1 MiB` (`MaxWireSpecBytes`), `<= 256` stages, `<= 1024` transitions, `<= 64` actors/stage, `<= 4096` byte text fields |
| **Independent Trust Input** | Pinned `ProtocolID`, `SpecDigest`, participant public keys, and `TrustedSoDContextV3` |
| **Canonical Example** | `{"version":3,"protocol_id":"proto-v3-1","nonce":"n1","participants":[...],"stages":[...],"review_policy":{}}` |
| **Expected Decision** | `Validate()` + `Digest()` succeed; cycles, unreachable stages, static SoD overlaps, or `version != 3` rejected |

### 4.2 `task_claim_v3` (`TaskClaimV3`)
| Property | Specification |
|---|---|
| **Owner** | `TaskSpec.Authority` |
| **Authenticated Context** | `TaskClaimV3SignDomain` = `"nexum/v3/task-claim/v3\x00"` (Ed25519 over `domain || SHA256(canonical JSON)`) |
| **Explicit Binding** | `wire_generation: 3`, `wire_schema: "nexum.wire/v3"`, `wire_kind: "task_claim_v3"` |
| **Allowed Fields** | `wire_generation`, `wire_schema`, `wire_kind`, `goal_id`, `task_id`, `authority_id`, `worker_id`, `request_id`, `protocol_id`, `spec_digest`, `expected_generation`, `generation`, `lease_until_height`, `resolved_dependencies`, `parent_lease`, `attenuated_envelope`, `require_causal_sod`, `sod_policy_digest`, `signature` |
| **Normalization** | `generation == expected_generation + 1`; `lease_until_height >= 2`; `resolved_dependencies` match `TaskSpec.PlannedDependencies` |
| **Max Sizes / Counts** | `1 MiB`, `<= 64` resolved dependencies |
| **Independent Trust Input** | `TaskSpec` (with pinned `GoalID`, `TaskID`, `Authority`) |
| **Canonical Example** | `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"task_claim_v3","goal_id":"...","task_id":"...","generation":1,...}` |
| **Expected Decision** | Verified claim authorizes exactly one `(TaskID, ProtocolID, SpecDigest, WorkerID, Generation)` attempt |

### 4.3 `task_terminal_binding_v3` (`TaskTerminalBindingV3`)
| Property | Specification |
|---|---|
| **Owner** | `TaskSpec.Authority` (or protocol authority for standalone `protocol_v3_bundle`) |
| **Authenticated Context** | `TaskTerminalBindingV3SignDomain` = `"nexum/v3/task-terminal-binding/v3\x00"` |
| **Explicit Binding** | `wire_generation: 3`, `wire_schema: "nexum.wire/v3"`, `wire_kind: "task_terminal_binding_v3"` |
| **Allowed Fields** | `wire_generation`, `wire_schema`, `wire_kind`, `goal_id`, `task_id`, `authority_id`, `worker_id`, `protocol_id`, `spec_digest`, `transcript_digest`, `generation`, `finalized_at_height`, `selected_stage_id`, `selected_report_digest`, `work_outcome`, `resolution_outcome`, `outcome`, `protocol_phase`, `disposition`, `manifest`, `incomplete_artifacts`, `artifacts`, `successor_spec_digests`, `reason_hash`, `require_causal_sod`, `sod_policy_digest`, `signature` |
| **Normalization** | `artifacts` sorted by `(Slot, Digest)`; `successor_spec_digests` unique sorted SHA-256 (`<= 16`); `transcript_digest == ComputeProtocolV3TranscriptDigest(spec, transcript)` |
| **Max Sizes / Counts** | `2 MiB`, `<= 64` artifacts/manifest outputs, `<= 16` successor digests |
| **Independent Trust Input** | Pinned `ExpectedTaskID`, `ExpectedResultHash` (or `ExpectedHead`), `ExpectedAuthority`, `TrustedSoDContextV3` |
| **Canonical Example** | `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"task_terminal_binding_v3","protocol_id":"...","outcome":"accepted",...}` |
| **Expected Decision** | Produces kernel-minted `GovernanceEvidenceFact` & `VerifiedEvidenceFact`; transcript alone without verified terminal binding is rejected |

### 4.4 `task_handoff_v3` (`TaskHandoffV3`) & `protocol_v3_bundle` (`ProtocolV3EvidenceBundle`)
| Property | Specification |
|---|---|
| **Owner** | Task / Protocol Authority + signed Worker/Witness/Decider transcript actors |
| **Authenticated Context** | `TaskHandoffV3HashDomain` = `"nexum/v3/task-handoff/v3\x00"`, `ProtocolV3EvidenceProofHashDomain` = `"nexum/v3/evidence-proof/v3\x00"` |
| **Explicit Binding** | `wire_generation: 3`, `wire_schema: "nexum.wire/v3"`, `wire_kind: "task_handoff_v3"` or `"protocol_v3_bundle"` |
| **Allowed Fields** | `TaskHandoffV3`: wire header + `task`, `claim`, `spec`, `transcript`, `terminal`, `sod_proof`, `result`. `ProtocolV3EvidenceBundle`: wire header + `authority`, `spec`, `transcript`, `terminal`, `sod_proof` |
| **Normalization** | All nested specs/transcripts/claims/bindings cross-checked for matching `ProtocolID`, `SpecDigest`, `TranscriptDigest`, `AuthorityID`, `Generation`, `Outcome`, and `Result` hash |
| **Max Sizes / Counts** | `2 MiB` (`MaxWireAttestBytes` for terminal bindings; `8 MiB` `MaxWireBundleBytes` for full bundles) |
| **Independent Trust Input** | `TaskHandoffV3Pins` (`ExpectedTaskID`, `ExpectedResultHash`, `ExpectedAuthority`, `SoDContext`) |
| **Canonical Example** | `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"task_handoff_v3","task":{...},"claim":{...},"spec":{...},"transcript":{...},"terminal":{...},"result":{...}}` |
| **Expected Decision** | Verified `TaskResult` + all 27 `VerifiedEvidenceFact` fields; missing required SoD context or nested V2 payload rejected |

### 4.5 `accord_public_v3` (`PublicAccordV3Spec`, `PublicAccordV3Ballot`, `PublicAccordV3Veto`, `PublicAccordV3Outcome`, `PublicAccordV3Bundle`)
| Property | Specification |
|---|---|
| **Owner** | Accord initiator (spec), admitted proposers/attesters/voters/vetoers/resolvers |
| **Authenticated Context** | `PublicAccordV3SpecDomain` (`"nexum/v3/accord-public/spec/v3\x00"`), `PublicAccordV3BallotSignDomain` (`"nexum/v3/accord-public/ballot/v3\x00"`), `PublicAccordV3VetoSignDomain` (`"nexum/v3/accord-public/veto/v3\x00"`), `PublicAccordV3ProposalSignDomain`, `PublicAccordV3AttestSignDomain`, `PublicAccordV3FreezeSignDomain`, `PublicAccordV3ResolveSignDomain`, `PublicAccordV3ExpireSignDomain` |
| **Explicit Binding** | `wire_generation: 3`, `wire_schema: "nexum.wire/v3"`, `wire_kind: "accord_public_v3"` / `"public_ballot_v3"` / `"public_veto_v3"` / `"public_outcome_v3"` |
| **Allowed Fields** | Distinct plaintext `PublicAccordV3Ballot` (`choices: [{option_id, position}]`, `revision`, `proposal_state_digest`, `rationale_hash`, `cast_at`, `signature`) — zero Paillier/HE fields |
| **Normalization** | `privacy` MUST be `"public"` (or `""` -> `"public"`); `tie_break` defaults `""` -> `"deadlock"`; `choices` sorted by `option_id`; frozen options sorted by `id`; `evidence_ids` sorted unique |
| **Max Sizes / Counts** | `1 MiB` spec, `64 KiB` ballot/veto, `8 MiB` bundle; `<= 256` participants/voters, `<= 32` options, `<= 16` evidence slots |
| **Independent Trust Input** | Pinned `ExpectedAccordID`, `ExpectedHead`, participant public keys, `TrustedSoDContextV3` |
| **Canonical Example** | `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"public_ballot_v3","accord_id":"acc-1","proposal_state_digest":"...","voter_id":"...","revision":1,"choices":[{"option_id":"opt-a","position":"approve"}],...}` |
| **Expected Decision** | Pure governance evaluation with zero HE provider; rejects V2 evidence/bindings, duplicate equivocation, voting pre-freeze, and unauthorized actors |

### 4.6 `accord_two_phase_sealed_v3` & `accord_threshold_v3` & `threshold_partial_v3`
| Property | Specification |
|---|---|
| **Owner** | Accord authorities, voters, threshold custodians |
| **Authenticated Context** | Existing `TwoPhaseAccordSpecDomain`, `TwoPhaseProposalSignDomain`, `TwoPhaseAttestSignDomain`, `TwoPhaseFreezeSignDomain`, `TwoPhaseBallotSignDomain`, `TwoPhaseTallySignDomain`, `TwoPhaseThresholdPartialSignDomain`, `TwoPhaseThresholdTallyDigestDomain` |
| **Explicit Binding** | Wrapped in `V3AccordExportBundle` (`wire_generation: 3`, `wire_schema: "nexum.wire/v3"`, `wire_kind: "accord_two_phase_sealed_v3"` or `"accord_threshold_v3"` with exactly one non-nil body) |
| **Allowed Fields** | `TwoPhaseSealedAccordSpec` (includes `policy_hash`, `min_participation_count`, `min_participation_weight`, `min_approval_margin_weight`, `promotion`), `TwoPhaseSealedAccordBundle`, `TwoPhaseThresholdPartialDecryption`, `TwoPhaseThresholdAccordBundle` |
| **Normalization** | `tie_break` defaults `""` -> `"deadlock"`; `SpecDigest` length-frames sorted participants, proposers, attesters, voters, evidence, genesis options, mandatory roles, policy/quorum/margin/promotion, and threshold roster; `PartialDecryptions` sorted ascending by `authority_index`; `TalliedAt == max(partial.CreatedAt)` |
| **Max Sizes / Counts** | `4 MiB` ballot/partial (`MaxWireBallotBytes` / `MaxWirePartialBytes`), `8 MiB` bundle (`MaxWireBundleBytes`), `3072 <= even bits <= 8192`, `2 <= t <= n <= 64` |
| **Independent Trust Input** | Pinned `ExpectedAccordID`, `ExpectedHead`, `TrustedSoDContextV3`; partial ingress decoded strictly from opaque JSON bytes before any map conversion |
| **Canonical Example** | `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_two_phase_sealed_v3","two_phase_sealed":{...}}` |
| **Expected Decision** | Offline proof verification + pure `EvaluateGovernance` decision; rejects multi-body/zero-body envelopes, stale snapshots, duplicate partials, or V2 evidence |

### 4.7 `accord_promotion_v3` (`AccordPromotionLineage`)
| Property | Specification |
|---|---|
| **Owner** | Target gate initiator (committed into `TwoPhaseSealedAccordSpec.PolicyHash` & `SpecDigest`) |
| **Authenticated Context** | `AccordV3PromotionPolicyDomain` = `"nexum/v3/accord-promotion/policy/v3\x00"` |
| **Explicit Binding** | `wire_generation: 3`, `wire_schema: "nexum.wire/v3"`, `wire_kind: "accord_promotion_v3"` |
| **Allowed Fields** | `wire_generation`, `wire_schema`, `wire_kind`, `source_accord_id`, `source_spec_digest`, `source_head`, `source_outcome_hash`, `source_policy_hash`, `frozen_option_ids` |
| **Normalization** | `frozen_option_ids` unique, non-empty (`1..32`), sorted ascending; target defaults to `two_phase_sealed` with fixed options (`MinProposals=0`) |
| **Max Sizes / Counts** | `64 KiB`, `1..32` frozen option IDs |
| **Independent Trust Input** | Verified native `PublicAccordV3Bundle` pinned to `(source_accord_id, source_head)` |
| **Canonical Example** | `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_promotion_v3","source_accord_id":"...","frozen_option_ids":["opt-a","opt-b"]}` |
| **Expected Decision** | Commits source lineage to new sealed gate; rejects open/non-public source, retired `sealed_paillier` target, or unsupported veto carry-over |

### 4.8 `store_profile_marker_v3` (`StoreProfileMarker`)
| Property | Specification |
|---|---|
| **Owner** | Local/SQL store initialization (`OpenProtocolV3Store`, `OpenAccordV3Store`) |
| **Authenticated Context** | AES-256-GCM authenticated checkpoint stored at deterministic key `Hash("nexum/store-profile-marker/v3")` |
| **Explicit Binding** | `store_schema: "nexum.store/v3"`, `protocol_generation: 3`, `wire_profile: "nexum/v3"`, `wire_schema: "nexum.wire/v3"`, `store_kind: "protocol_v3" | "accord_v3"` |
| **Normalization** | Written atomically on empty store creation; verified on every subsequent open |
| **Max Sizes / Counts** | `8 KiB` (`MaxWireMarkerBytes`) |
| **Expected Decision** | Non-empty store missing marker -> `ErrStoreProfileMissing`; mismatched generation/schema/kind -> `ErrStoreProfileMismatch` before any mutation |

---

## 5. Storage & Persistence Separation

1. **Intact signed bytes:** `ProtocolV3Store` and `AccordV3Store` persist exact canonical signed public JSON bytes (`raw_signed_bytes`) separately from derived summary/index records.
2. **Rebuildable indexes:** Derived indexes can be discarded and deterministically rebuilt purely by re-verifying the intact signed public bytes offline without re-signing anything.
3. **Zero private capabilities:** Private keys, Paillier factors, threshold shares, and ballot openings MUST NEVER be persisted in V3 public stores or exported bundles.
4. **Cutover safety:** A store profile marker exists solely for rejection and diagnosis—never to select a historical V2 reader. A breaking generation cutover requires a fresh storage namespace.

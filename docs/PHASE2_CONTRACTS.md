# Catena Phase 2 · Trust, signed evidence and execution

**Revision 2 · 20 December 2026 · Go reference implementation, not a deployed protocol**  
[Go implementation, Fari 4 source, decision tables and JSON vectors](README.md)

> [!IMPORTANT]
> **Decided for v1:** independently timestamped evidence remains usable for historical review after routine rotation, key expiry and report expiry. A compromise invalidates the affected history. Historical evidence can establish what was signed then. It can never revive a lease, grant, approval, spend or publication right now.

**Recommendation:** add three packages to Nexum v3, not three repositories. Reuse `nex.SignedPacket` for every signature. Keep existing reports and handoffs byte-for-byte intact. Put launch authority in Nectere and the resource owners, never in a portable proof.

| Layer | Question it answers | What a positive result does **not** mean |
|---|---|---|
| A · `contract/trust` | Is this key authorized for this principal, role and scope, according to an independently anchored log? | That the verifier has seen the latest possible revocation. |
| B · `contract/attest` | Did that principal sign these exact bytes for this audience and context? | That the claim is true, the computation reproduced, or work may run. |
| C · `contract/execution` | Did the authorized host report the required controls on this exact attempt, with evidence the reviewer can check? | That a compromised host told the truth, or that the lease is still live. |

**First working slice:** register a Speculum reporter, bracket a signed `agent-report/v1` with two of three independent time authorities, and have Legatus separate **current**, **historical only**, **unsigned**, **invalid** and **trust out of date** from the report's own status. The kit replays the same signed bytes before and after a later compromise notice. Only then implement a single fenced, no-network Linux worker profile. Portus relocation and the remaining witness import changes can ship independently; neither changes these v1 bytes.

## 1. Architecture and compatibility

```mermaid
flowchart LR
  R["Pinned operator root"] --> A["A · Verified key snapshot"]
  A --> B["B · Signed evidence"]
  T["Independent time authorities"] --> B
  T --> X["Historical verification · Fari 4"]
  B --> X
  A --> X
  X --> Y["Audit record only"]
  P["Pactum terms + Nexum lease"] --> G["C · Execution grant"]
  F["Fabrica reservation + local profile"] --> G
  B --> G
  G --> H["Nectere host checks live fences"]
  H --> O["Conspectus journal + control evidence"]
  O --> S["C · Signed host receipt"]
  B --> S
  S --> V["Independent review"]
  B --> V
```

**Go import direction:** `contract` → `nex`; `trust` → `contract`, `nex`; `attest` → `trust`, `contract`, `nex`; `execution` → `attest`, `trust`, `contract`. Never import Nectere, Pactum, Fabrica, Conspectus or Speculum from Nexum. Satellite adapters translate verified local types. The kit uses `example.org/catena/contract` as a non-published stand-in for `github.com/WillBeebe/nexum/v3/contract`. Go struct tags and declaration order in the kit are normative for this draft. The excerpts below abbreviate tags. The kit implements pinned log replay, the time protocol, historical verification and historical run linkage. The general live services and deployment adapters are still proposals. `Snapshot`, `Checks`, the clock, the height source and all local expectations are trusted process inputs, never deserialized implementations.

**Existing contracts checked:** `nex.Public` identifies the full signing + encryption key pair; `nex.TaskLease` carries generation and height; `nex.EvidenceManifest` names inputs, outputs, method and claims. No assumption of a separate `TaskLeaseV3` or an `EvidenceManifestV3`. Retain native verification of Nexum handoffs, [Speculum revocations](https://github.com/WillBeebe/speculum/blob/main/lifecycle.go), [Fabrica strict grants](https://github.com/WillBeebe/fabrica/blob/main/strict-grants.md), [Nectere worker profiles](https://github.com/WillBeebe/nectere/blob/main/docs/worker-grants.md) and [Conspectus journals](https://github.com/WillBeebe/conspectus/blob/main/PROTOCOL.md). An additional check can deny; it cannot override a native denial.

## 2. Shared v1 wire profile

### Bytes and bounds

- For **new** records, use compact UTF-8 JSON exactly equal to Go `encoding/json.Marshal` of the specified structs, default escaping, field order as declared, no BOM or trailing newline. Require all fields except `omitempty` fields, which are absent when empty. No explicit `null`, unknown fields, duplicate or case-variant keys, invalid UTF-8, unpaired surrogates, trailing data or alternative encodings. Bound bytes and depth **before** allocating. Decode strictly, validate, re-encode and require byte equality. Never normalize signed input to make it pass.
- Identifiers are case-sensitive ASCII `[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}` except where narrower rules apply. Exact equality only, no patterns. UTC timestamps must round-trip through `time.RFC3339Nano` with `Z`; intervals are `[start,end)`. Use explicit nonzero verifier time, no implicit clock or grace. Reject future signatures. Maximum depth 32. New counts, byte sizes and units are strings matching `0|[1-9][0-9]*`, parsed as `uint64`, checked again before converting to narrower native fields. No floating-point limits.
- `H(b)` = lowercase hex SHA-256 of the **exact** bytes `b`, no prefix. `Ref = {sha256,size,media_type}`. `application/json` for the new bodies and manifest; allow other media types only via an explicit payload adapter. Use `nex.ArtifactRef.Verify` after enforcing the local bound. A changed trailing LF changes the ref. Existing opaque artifacts, native manifests and packet metadata keep their own encodings, including native numeric fields. Do not reserialize legacy reports before hashing.
- Caps: 65,536 bytes per signed body, 96 KiB per serialized packet, 8 MiB per bundle, 4,096 key events, 1 MiB per manifest, 16 MiB per report or claim state, 64 KiB per detached grant, receipt or observation. Control evidence and journals each ≤64 MiB, ≤256 MiB total per review; stream under a tighter local cap when configured. Reject oversized inputs. No automatic network fetch, decompression or path lookup from evidence.

### One packet profile, five uses

| Signed body schema | Nexum kind | Exact `stream_id` |
|---|---|---|
| `nexum/key-event/v1` | `audit` | `key-event/v1/` + `H(body)` |
| `nexum/key-checkpoint/v1` | `audit` | `key-checkpoint/v1/` + `H(body)` |
| `nexum/attestation/v1` | `artifact` | `attestation/v1/` + `H(body)` |
| `nexum/time-challenge/v1` | `audit` | `time-challenge/v1/` + `H(body)` |
| `nexum/time-receipt/v1` | `audit` | `time-receipt/v1/` + `H(body)` |

For each use, `version=1`, `seq=0`, `total_packets=1`, `author_id=pub.ID()`, `created_at_utc` is the signed issue time, and `prev_packet_hash=nex.PacketGenesisHash(streamID, kind, authorID)`. Set `payload_bytes=body`, `payload_sha256=H(body)`. Use the native padded standard base64 encoding of bytes. `nex.SignPacket` and `nex.VerifyPacket` own the signature domain and signing algorithm. In addition to `VerifyPacket`, require the **expected** kind, schema, stream, genesis and single-packet framing. `ID(p)` is `p.TryPacketHash()` with error propagation, not `H(JSON(p))`. Log predecessor links live inside the body, not in the packet genesis field.

```go
// Shared capability. The adapter selects a purpose-restricted key handle.
type Signer interface {
    Public() (nex.Public, error)
    SignPacket(context.Context, nex.SignedPacket) (nex.SignedPacket, error)
}
```

Signer APIs take a prepared packet, never arbitrary messages from a peer. Validate policy and signer role before signing. Verify the output against the prepared fields and pinned public key. Local adapters may wrap `nex.Identity`; no seeds, private files, tokens, environment values or key handles cross the wire. Remote key-service support requires matching native packet test vectors first. Do not implement another signing algorithm.

## 3. A — `TrustBundle` and `KeyLog`

**Decision:** a single independently provisioned root per trust domain, with one level of delegation. Separate roles use separate signing keys. No online directory, cross-root trust inference or root self-replacement in v1.

```go
// In package trust. Hash is the last event's packet ID.
type Head struct { Sequence string; Hash string }
type Anchor struct { Root nex.Public; Domain string; Floor Head; MaxAge time.Duration }
type KeyLog interface {
    Append(context.Context, contract.Signer, Event, time.Time) (nex.SignedPacket, error)
    Seal(context.Context, contract.Signer, Checkpoint, time.Time) (nex.SignedPacket, error)
    Verify(raw []byte, anchor Anchor, now time.Time) (Snapshot, error)
    Advance(context.Context, Anchor, Snapshot) error
}
type Snapshot interface {
    Domain() string
    Head() Head
    Resolve(Query) (nex.Public, error)
}
```

`TrustBundle` is `{schema:"nexum/trust-bundle/v1",events:[packet…],checkpoint:packet}`. The bundle supplies **no root**. Provision `{domain, root, floor, maxAge}` independently; persist a nonzero known head even for first enrollment. An empty operator ledger may be initialized locally but is never a valid verification anchor. Check `Public.Validate()` and ID on every key. `nex.Public` wire fields are `signing_key`, `encryption_key`. Use the native `Public.ID()` algorithm. Neither the SHA-256 of the serialized public-key file nor the raw Ed25519 key, a key label or a party name is the Nexum key ID.

| Event op | Required in addition to `schema,domain,sequence,previous,op` | Transition at signed event time |
|---|---|---|
| `delegate` | `next` | Add a fresh key for `(principal,role,scope)`. No overlapping active binding for that tuple. |
| `rotate` | `target`, `next` | Target is the current key ID. Retire it and activate a fresh key for **the same tuple** atomically. |
| `revoke` | `target`, `reason` | Permanently tombstone a known active, retired or expired key. Reason: `compromise`, `withdrawn` or `superseded`. No replacement implied. |

Forbid other combinations. `next = {principal,role,scope,key,not_before,not_after}`. `not_before` equals event issue time; `not_after` is later. Reject root reuse, reused signing keys even with a different encryption key, duplicate IDs, second tombstones and role changes via rotation. `delegate` after expiry or revocation needs a new signing key. Root custody stays separate from delegates. Root rollover or compromise freezes automated acceptance until a new root and floor are provisioned out of band.

**Replay algorithm**

1. Require nondecreasing event times, `sequence` exactly 1…N, first `previous=H(empty bytes)`, subsequent `previous=ID(prior event)`. Verify every root packet with the independently pinned key and domain. Enforce transition rules in sequence order. Writers serialize appends, persist before publishing and never sign conflicting successor heads.
2. Root signs `{schema:"nexum/key-checkpoint/v1",domain,head:{sequence,hash},expires}`. Require exact last event ID and count. Last event time ≤ checkpoint time ≤ `now` < `expires`; also `now < checkpoint time + MaxAge`. A root can refresh the same head without fabricating a key event. Suggested deployment defaults: refresh daily, maximum age 48 h for review; use a tighter issuance/launch policy if the operator can refresh more frequently. An unavailable fresh checkpoint stops strict operations.
3. Require an exact event at the locally retained floor. Reject shorter logs (`rollback`) and conflicting history (`fork`). Compare-and-swap the verified floor durably before relying on a newer snapshot; on contention reload and recheck ancestry. Snapshot freshness and the current floor must still hold on use. Store independent floors by `(domain,root ID)`; never silently reset after a restart. A self-contained offline log cannot detect an unseen split view. Compare heads over independent channels for that.
4. `Resolve(Query{KeyID,Principal,Role,Scope,SignedAt,Now,At})` requires `At` to be a known prefix, the key active there and at signing, and **still active** in the verified current snapshot at `Now`. Reject old signatures for current reliance after rotation, expiry or revocation, even if backdated. For historical reliance use the separate `HistoryWindow` and `VerifyHistorical` path in §4.1. Retain old public keys, the entire authenticated event prefix, the retirement boundary and any later tombstone. Re-evaluate dependent findings on trust changes. Do not call live `Resolve` with an old `Now` or substitute the signer’s claimed time.

**Legacy keys:** initially preserve existing Pactum keyrings, Forum issuer pins, Concordia keys, Speculum builder pins and Conspectus signer pins. A verified `nex.Public.Signing` may be projected to a satellite's native key only under explicit role, scope, principal and pin equality. For signers without a Nexum identity, retain native checks and enroll a separate evidence signer; do not invent an encryption key or silently reinterpret signatures.

## 4. B — detached `SignedReport` / `Attestation`

`SignedReport` is a Go alias of `nex.SignedPacket`. Its signed body is an `Attestation`. The payload is a separate immutable byte stream. For a CLI, preserve the existing stdout and write the packet to an explicitly requested sidecar. No second unsigned copy of the signed fields is authoritative.

```go
// In package attest. want is supplied by the relying party, never copied from raw.
type Codec interface {
    Sign(ctx context.Context, signer contract.Signer, view trust.Snapshot,
        body Attestation, now time.Time) (SignedReport, error)
    Verify(raw []byte, payload, manifest io.Reader, view trust.Snapshot,
        want Expect, now time.Time) (Verified, error)
}
```

**Decoded example** (pretty-printed only; exact bytes in the kit):

```json
{
  "schema": "nexum/attestation/v1",
  "domain": "lab.example",
  "head": {"sequence":"4","hash":"1742d11620e33e81eb05aec216fef3e8bad2ed14e59f1478a7ffc1ae258d23ea"},
  "principal": "speculum",
  "role": "reporter",
  "scope": "repo:demo",
  "audience": "review.example",
  "kind": "agent-report/v1",
  "subject": "speculum",
  "payload": {"sha256":"db7e2e070402e8d169fb60f764332a8ea9dcdd4fc1d1439ea9231326368b94e5","size":"123","media_type":"application/json"},
  "expires": "2026-12-20T12:35:00Z"
}
```

| `kind` | Exact role | Required context beyond the common fields |
|---|---|---|
| `agent-report/v1` | `reporter` | `subject` = native project. Standalone display has no attempt or manifest. Task evidence requires both. |
| `nexum/claim-change/v1` | `claim_author` | `scope` = graph ID, `subject` = claim ID; `previous` required after revision 1. No attempt or manifest for this profile. |
| `nexum/execution-grant/v1` | `grant_issuer` | `subject` = session, exact `attempt`, no manifest. Expires with grant. |
| `nexum/sandbox-attestation/v1` | `host_attester` | `subject` = session, `principal` = host, exact `attempt`, mandatory manifest. |

Forbid `previous` except for successor claims. Reject unregistered kinds and role/kind mismatches. `attempt` consists of the exact lease values `{goal,protocol,task,worker,request,generation,lease_until_height}`. The lease's parent and attenuation constraints remain native checks, never reconstructed from this projection. `Expect` pins domain, principal, role, scope, audience, kind, subject, optional attempt, manifest and predecessor, with local byte and age caps. For task evidence the independently expected output digest comes from the pinned manifest, not the signer. For grants, the operator config selects one execution audience shared by issuer, host and reviewer; audience alone confers no access.

**Live verification order:** bound and parse; look up `packet.author_id` under the locally expected tuple, using signed time and cited head only as untrusted lookup hints; verify the packet and profile; compare all expected fields, including audience, kind, subject, attempt, previous and manifest presence and pins. Require `issued ≤ now < expires` and `now < issued + want.MaxAge`. All policy bounds must be positive. Check exact payload size and hash, then any manifest. Return `Verified{Body,PacketID,SignerID,SignedAt,CheckedAt}` or a typed failure; do not expose a partial success. The consumer must parse those **same bytes** under its native schema and verify any underlying claims. Never reopen a mutable path without rechecking its hash.

**Manifest without a hash cycle:** freeze the native `nex.EvidenceManifest` first, encode with its native tags and field order, validate it and bind its exact bytes by `Ref`. It must not reference its own future wrapper or receipt. For a task report require the report payload in `Outputs` under `report`; for a sandbox receipt require `Inputs[execution_grant]` to reference the exact detached grant and `Outputs[result]` to match the successful result when present. Require the expected method hash and slot identities independently; resolve and verify referenced bytes. A later, outer handoff can name the packet, payload and frozen manifest as artifacts. Keep existing required-method hash domains and proof slots unchanged.

**Standalone satellite evidence:** Pactum, Concordia, Fabrica, Speculum and Instantia can start by signing their existing report bytes. A report about an agreement is not a signed agreement. Retain the native agreement, aggregate or verdict as separate evidence; add a versioned kind and native parser before permitting direct reliance on any new payload type. In Legatus, keep the dependency-free renderer independent of Nexum: a trusted importer can use the codec, or a standalone verifier can be qualified with the same vectors. Never trust an input JSON field claiming verification.

**Claims:** `ClaimChange = {schema,graph,claim,revision,op,state?}`; `create` at 1, `replace` for the next complete native post-state, `revoke` for a terminal tombstone with no state. Require `state` otherwise, verify its referenced bytes, match graph/claim and bind the principal to the locally authorized author. Do not sign a partial `ClaimRevision` patch. Commit the state and `previous=ID(last packet)` check atomically with the retained tip. Identical packet retries are idempotent; another packet for the same revision is a conflict. Protect the tip outside the mutable graph. A legacy unsigned snapshot requires an explicit reviewed genesis, not automatic trust on import.

## 4.1. Historical evidence is a first-release contract

**The question is narrower than current trust.** Could this exact signed packet have been produced during an interval when its signer was authorized for this purpose? A signature's `created_at_utc` is a claim by its author. A later independent stamp alone establishes an upper bound, not that the signature was made after the delegation started. Require an independent challenge **before** signing and an independent receipt **after** signing. The resulting bracket dates the signature, not the underlying build, measurement, start time or host behavior.

```mermaid
sequenceDiagram
  participant S as Evidence signer
  participant T as Independent time authorities
  participant V as Offline verifier
  S->>T: Profile digest and intent digest
  T-->>S: Fresh signed challenges
  S->>S: Sign attestation with ordered challenge commitment
  S->>T: Exact final Nexum packet and own challenge
  T-->>S: Signed receipt over challenge ID and exact packet
  S->>V: Packet, detached bytes, manifest and time proof
  V->>V: Check independent pins and replay latest trusted log
  V->>V: Apply Fari 4 policy and return historical finding only
```

### Go surface in the reference kit

```go
// Package attest. Times supplied to verification come from the relying party.
func Intent(body Attestation) (string, error)
func ProfileID(profile TimePolicy) (string, error)
func ChallengeSet(challenges []nex.SignedPacket) (string, error)
func (s TimeService) Begin(ctx context.Context, profile, intent string) (nex.SignedPacket, error)
func (s TimeService) Finish(ctx context.Context, challenge nex.SignedPacket, packet []byte) (nex.SignedPacket, error)
func VerifyHistorical(in Archive, anchor trust.Anchor, pins TimePins,
    want Expect, now time.Time) (Historical, error)

type Archive struct { Packet, Payload, Manifest, Proof, Log []byte }
type Historical struct {
    PacketID, SignerID, ProfileSHA256 string
    Earliest, Latest time.Time
    CheckedAt trust.Head
    Witnesses int
}
```

`Archive` is an in-process grouping of byte strings, not a new serialization. `Log` is the **fresh review bundle**, not necessarily the one saved at signing. Require a verified current head retained by the reviewer. `trust.ReplayPinned` checks that exact tip, the root signature on each event, order, transitions, prefix and checkpoint. A newer bundle first goes through the separate trusted floor advancement process. A reviewer may verify an old record offline with a recent enough locally provisioned checkpoint and time-key status. No perpetual freshness claim is possible while disconnected.

### Time authority policy

- Independently install `TimePolicy = {schema:"nexum/time-policy/v1",fari_sha256,quorum,max_span_ms,authorities}`. Each authority is `{operator,key,from,until,error_ms}` with a full `nex.Public`. Sort by ascending bytewise `key.ID()`. `profile_sha256=H(canonical TimePolicy)` covers the exact Fari source hash, roster, thresholds and clock bounds. Retain each approved historical profile by digest. Never use an untrusted profile or lower a threshold to obtain a pass.
- Support 1–8 authorities, `1 ≤ quorum ≤ N`. **Default deployment: 2 of 3**, with separate operators and independently maintained clocks. One authority is allowed only when specifically pinned. No duplicate signing key or operator, no root or delegate key, no signer/root operator, worker, beneficiary or other locally excluded administrator. Independence is an operator-provisioned fact, not something inferred from different IDs. Protect against common upstream clock failures. The guarantee requires at least one honest bounded clock in every accepted quorum. Two dishonest operators in a 2-of-3 roster can violate that assumption.
- `error_ms` is an operator-approved worst-case error radius, 1–30,000 ms. `max_span_ms` is 1–300,000 ms for the entire bracket. Use checked decimal strings. The example uses ±250 ms and 30 seconds. A production service must refuse issuance if synchronization, monotonicity, uncertainty monitoring or custody is unavailable. Its local `Clock` selects UTC; the requesting party cannot supply it. The kit injects clocks for testing, **not** a trusted UTC provider.
- `TimePins` supplies the historical policy **plus current** independently authenticated operator exclusions, blocked native key IDs and status time `AsOf`. Require `AsOf ≤ now < AsOf + MaxAge`. A blocked subject, root or participating clock key invalidates the proof; a routine clock rollover alone does not. Retain earlier public keys and their authorized intervals, update compromise status even after retirement, and freeze trust if status is missing. Do not consume pins embedded in a report. A stale head or stale revocation status means **refresh required**, not success.

### Wire algorithm

1. Freeze the detached payload and optional evidence manifest. Build the B body without `time_challenges_sha256`. `intent_sha256 = H(canonical body with only that field omitted)`. This commits the domain, cited key head, role, subject, scope, audience, attempt, payload ref, optional manifest and predecessor, and expiry. No hash cycle.
2. Each selected authority generates a fresh unpredictable 32-byte nonce and signs the following `audit` body. The authority's signed packet time is the lower-bound observation. The body is shown decoded; exact fixtures have no whitespace or LF.

```json
{"schema":"nexum/time-challenge/v1","profile_sha256":"70649e90de31d4e88fcc6bd7280359ee5608f2302d60d3e3360cc8eaa04cfba3","intent_sha256":"040c7b8c783d267c19f5b0dbac7ec6bab0a7c4db288c4569128e43e9b92d29f1","nonce":"90db27cf2e5136277723c414598017fe424d7133528cf3c8b60a53fd74f1d297"}
```

3. Check authority pins, the expected profile and intent. Choose the participating quorum **before** signing. Order challenges by packet `author_id`, strictly ascending. Set the final B field `time_challenges_sha256 = H(json.Marshal([]string{ID(c1),…,ID(ck)}))`. Sign the complete B packet normally. For archival reliance the field and its corresponding proof are mandatory. Old unbracketed B packets remain byte-identical for live consumers but cannot be promoted to historical evidence. A strict older reader that rejects the additive field must be upgraded first; never strip it from signed bytes.
4. Each participating authority receives its own challenge and the **exact completed B packet**, checks its challenge and records a new UTC observation. It signs this `audit` body, where `packet_id` is Nexum’s native packet ID and `packet_sha256` binds the exact canonical outer bytes including the signature. This is a statement of possession, not approval. Only the signed B metadata and payload commitments need to be disclosed to the time service; those can still be sensitive. Use approved private services for confidential scopes.

```json
{"schema":"nexum/time-receipt/v1","challenge_id":"324ce4b9f2507f7ece034373fa5304f884ab57a0468564480bef13c078336221","packet_id":"b7408bfc81dffbb22862af2a6b304ef682ad14f743439096a08fcc5e9f9ba2e8","packet_sha256":"749f0b6615956e8f7e3ababce890da21c3fa6d132fe042eb0a542b3ada09f988"}
```

5. Store `TimeProof = {schema:"nexum/time-proof/v1",pairs:[{challenge,receipt},…]}` with both native packets per entry, same strict order. Cap at 2 MiB, eight pairs. Require every committed challenge exactly once, matching authority on both sides, unique nonzero nonces, enough eligible operators, the exact profile, intent, IDs, hashes, packet kinds and stream genesis. No filtering failing pairs or mixing receipts across packets. If issuance fails, leave the packet unqualified. To change the participating set, retry with fresh challenges and a new signature, never automatically replay a task or overwrite a claim tip. An outer handoff may bind the time proof as another named artifact **after** signing.

### Interval and lifecycle rules

For pair `i` with signed challenge time `cᵢ`, receipt time `rᵢ`, and pinned uncertainty `εᵢ`, require `cᵢ ≤ rᵢ`. Its conservative closed bracket is `[cᵢ − εᵢ, rᵢ + εᵢ]`. Require each bracket inside the corresponding clock key’s `[from,until)` and containing the report's claimed signing time. Use the **outer** bounds across the committed set:

```text
L = min(cᵢ − εᵢ)                       U = max(rᵢ + εᵢ)
U − L ≤ max_span_ms                    U ≤ min(now, checkpoint_time, AsOf)
L ≥ max(delegation_start, cited_head_time)
U < min(key_not_after, rotation_or_withdrawal, report_expiry, issue_time + want.MaxAge)
```

Omit nonexistent cutoffs. A narrow or dishonest clock must not trim a wider honest interval into acceptance. Reject the whole bracket when it straddles a boundary, including equality at an exclusive cutoff. The signing time must agree with the proof; it never creates the proof. `want.MaxAge` constrains timeliness of the original evidence at the upper bound. The trust checkpoint and time-status freshness are evaluated at **review time**. Expiry of the report after a valid bracket is therefore distinct from stale review inputs.

| Situation | Historical finding | Live consequence |
|---|---|---|
| Routine rotation, natural expiry, `withdrawn` or `superseded` after `U` | `HistoricalOnly` when all other checks pass | No new authority under that old key. |
| `compromise`, even after retirement, or emergency block of an involved key | Reject, including previously cached findings. No guessed safe date. | Stop and re-establish trust. |
| No independent proof, signer clock alone, timestamp added later | `missing_time` or `bad_time` | No downgrade of a required policy. |
| Interval crosses retirement, has excessive uncertainty, or conflicts with context | Reject; preserve bytes for diagnosis. | No change to the original decision. |
| Current checkpoint or clock status missing, stale, or inconsistent | Hold for refresh or investigate fork. | No stale trust fallback. |

**Existing work:** an older report can be packaged now with a fresh bracket, but this proves only the new signature time, not the original publication date. A trusted external timestamp with different semantics needs its own explicitly versioned adapter; this design does not claim RFC 3161 interoperability.

### Fari 4 × Nexum 3

`history.fari` is the checked policy, not pseudocode. It contains two total, effect-free decisions: `role_matches` (4 kinds × 4 roles) and `history` (7 Boolean facts, 128 combinations). The compiler emits a Go package and `fari.table/1`; the kit checks all **144** rows against an independent expected result. Source SHA-256: `71e2d4d05c8cf6ec8894ac62f60ccefa0d812aedbb1034bbe33fa24fe4cfd136`. This digest is part of the independently pinned time profile, transitively committed by the signed challenge set. A different source cannot be silently substituted. The signed digest is a policy identity, not proof that the signer ran that code.

| Boundary | Responsibility |
|---|---|
| Go + Nexum 3 | Bounded decoding, native `Public.ID()`, packet/genesis verification, log replay, time arithmetic, authority and artifact pins. Reject malformed inputs before policy. Derive all facts locally. |
| Fari 4 | Enforce role/kind pairing and reduce freshness, compromise, quorum, time order, key window, evidence window and binding. Only one successful result: `HistoricalOnly`. Unknown tags or compiler errors fail closed. No external side effects. |
| Nectere / custody gate | Keep the actual signed task, lease, scope, decision, separation-of-duty and current-effect checks. Never feed a historical finding into a capability API. |

Fari 4 is the **source edition**, not an increment of `fari/stream/v1`, the table ABI, or the Nexum packet version. Compile at build time; do not add a runtime `fari/wire` import to Nexum. Preserve signed packets as opaque bytes through any Fari transport. The generated Go is the embedded evaluator; the table is an independently checkable projection, not a caller-supplied policy. Archive source, generated output, compiler provenance and profile digest for reproducibility. Reject unapproved historic evaluators rather than executing downloaded code. Review with the latest emergency blocks even when the original policy is retained.

For a V3 custody-protected effect, continue to use `nex.VerifyBoundaryProofClaim(claim, policy, nowUTC)` where available, the native `ComputeCustodyReviewBinding`, pinned reviewers, operator separation, execution-receipt checks and any required ActionCard verification. **Do not** replace the custody proof, modify its review digest, count time witnesses as approving reviewers, call the live gate with a historical time, or equate a Fari frame timestamp, ledger height or sequence with independent UTC. This is an integration rule, not a claim that the kit executes the custody gate.

### Concrete replay

The fixture reporter signs under head 3 at 12:03:15 UTC. Two of three fixture clocks establish **[12:03:09.750, 12:03:20.250]**. Rotation is 12:04, report expiry 12:06, clock key expiry 12:10. At 12:40 the verifier uses pinned head 4 and current operator status at 12:39: **historical only**. Replay with head 5, which records compromise of that same retired key: **rejected**. These are alternate trusted review inputs; a reviewer already at head 5 cannot choose head 4. The demo is deterministic and simulates the authorities on one machine.

For C, `execution.TraceArchive` verifies separately bracketed grant and host packets at a common current head, requiring both the issuer and host operators excluded from time service, exact expected grant, native grant ID, body digest, matching session, attempt, fence and manifest. For this strict trace the grant’s upper bound must precede or equal the recorded start (or denial), and the recorded end must precede or equal the receipt’s lower bound. Delay conservatively or record an indeterminate result if clock uncertainty prevents that ordering. The trace reports the host’s **claimed** outcome. A verified denial is still a denial; a reported success still needs native observer, control, artifact and custody review. Do not timestamp an old grant after the fact to recreate authority.

## 5. C — `ExecutionGrant` → `SandboxAttestation`

**Decision:** both are detached JSON payloads signed through B, with **different keys**. The issuer signs what may run; the host signs what happened. The worker must not possess either signing capability. No command strings, credentials, raw environment values, local unit IDs or absolute provider paths belong in these records.

```go
// In package execution. Input holds the original Packet, Body and Manifest bytes.
type Verifier interface {
    CheckGrant(input Input, view trust.Snapshot, want Expected,
        now time.Time, height uint64) (ExecutionGrant, error)
    ReviewRun(grant, receipt Input, view trust.Snapshot, want Expected,
        manifest contract.Ref, checks Checks, now time.Time) (Review, error)
}
```

`Expected` is reconstructed from verified issuer records and local policy, **not** the candidate grant. `CheckGrant` requires exact equality with that normalized projection; it is a preflight, not a launch token. `ReviewRun` authenticates both packets under current trust and compares all bindings. `Checks.Control`, `Checks.Journal`, `Checks.Result` are trusted local adapters, not callbacks chosen by the worker. An authenticated denial may be displayed via B; `ReviewRun` returns success only for complete, conforming runs. After grant expiry, `TraceArchive` can authenticate historical records under §4.1. It never returns `Review`, renews a grant or certifies effective controls. Allow explicit time for live review when sizing the lease.

### Grant fields and derivation

| Required field(s) | Authoritative source and rules |
|---|---|
| `schema,attempt` | `nexum/execution-grant/v1`, current Nexum lease. Check actual generation, protocol, worker, request and `height < LeaseUntilHeight`, including parent and narrowed envelope. Height is not UTC. |
| `agreement_digest,revision` | Current Pactum `Agreement` after signature, chain, predecessor and active revision checks. Parse the native `sha256:` prefix exactly once after validation; store the bare hex. Respect completion window, required tools and review requirements. An older signed revision is not sufficient. |
| `reservation` | `{id,fence,machine,grants_sha256}` from active `CheckCurrent(id,fence)` and `H(Reservation.GrantsJSON())`. Require a nonzero fence and matching owner and machine mapping. A nil capacity-only grant is ineligible. A strict empty grant grants no workspace or models. |
| `profile_digest,host,session,observer` | Native `Spec.Digest(workspace)` on the claim-bound profile, authorized host principal, fresh 16 random bytes in lowercase hex, pinned Conspectus Ed25519 signer in lowercase hex. Verify machine-to-host and host-to-profile bindings independently. |
| `not_before,expires` | Earliest authorized start and exclusive deadline, intersecting operator, agreement, reservation and key bounds. Check runtime duration separately; reject an empty intersection. No implicit extensions. |
| `limits,required` | Effective least privilege, not the host's advertised maximum. No absent fields. Local policy sets the minimum required controls. A sender may not relax them. |

**`limits` encoding.** Positive `cpu_milli`, `memory_bytes`, `timeout_seconds`, `max_open_files`, `compute_credits`; nonnegative `spend_usd_micros`. CPU percent × 10 = millicores for the existing profile; MiB × 1,048,576 = bytes. Reject overflow or a nonrepresentable limit rather than rounding upward. Compute credits, Nexum budget units and USD are **not** interchangeable. Convert Pactum USD cents × 10,000 only when the agreement explicitly covers that spend category. Refuse unmapped currencies or budgets. No zero-as-unlimited interpretation.

- `models`: sorted by exact `id`; each `{id,tokens,usd_micros}` has positive caps in this narrower profile. Empty means deny all. Model serving requires a future adapter controlling every call, reserving upper bounds before dispatch, retaining ambiguous holds and settling trusted usage. The first isolated Linux profile requires `models:[]`, `spend_usd_micros:"0"` and `egress:"deny"`. No accelerators in this profile.
- `mounts`: sorted by `path`, each `{kind,path,access}`. `file|directory|repo`, `read|read_write`. Convert Fabrica absolute paths beneath the pinned provider root into literal workspace-relative POSIX paths for Conspectus. Reject empty, absolute, dot, parent, backslash, control characters, overlapping paths, links, mount crossings, type changes and implicit whole-workspace access. Cap at 128 scopes with 64 segments and 1,024 bytes per path. Use descriptor-based resolution at launch. An empty array is explicit deny-all; never pass a nil scope pointer to the legacy launcher.
- `tools,regions,env_allowlist`: unique, bytewise-sorted lists (≤64 each). Tools are operator-defined IDs, not commands. Required Pactum tools must survive intersection; a mapped tool must be enforceable, not merely mentioned in an approved profile. Regions require a trusted placement/data policy; a host label alone is not sufficient. Environment names match `[A-Z_][A-Z0-9_]{0,63}`. Empty grants no inherited variables. No wildcards. Reject any requirement without a trusted adapter.

### Launch and review state machine

1. **Admit.** Verify A/B, match the expected grant and check current authorities. Persist `(domain,protocol,task,generation,request,session,grant ID)` in a durable launch journal with a uniqueness constraint on the lease attempt, not merely session. One attempt, at most one launch. A retry reads the recorded outcome; uncertain dispatch is held for reconciliation, never automatically rerun.
2. **Prepare.** The host derives `leaseworker.Spec` from its own validated profile. `RuntimeGrant` remains launcher-local. Verify control support, install restrictions before untrusted code runs and require Conspectus `activate` with expected signer. Bind `Binding.Grant=H(grant body)`, session, worker, task, protocol, generation, reservation, fence and identical ordered scopes. Use a new opt-in binding profile rather than silently changing an existing worker-grant digest.
3. **Start and enforce.** Serialize final authority checks and launch against supersession at the owning resource. `CheckCurrent` followed by an unrelated process start is **not** atomic. Where a common fence or issuer-backed interlock is unavailable, refuse strict launch. Recheck validity on renewals and at every externally visible write or publish, with atomic generation/fence enforcement at the destination. Stop on loss of authority, block publication, preserve evidence. Do not claim the current `RunWithGrant` return value proves enforcement; the adapter needs actual control readback and a trusted completion path.
4. **Record.** Stop writes, authenticate the terminal observer acknowledgement, persist control evidence, freeze the manifest, then sign the receipt. A crash after dispatch is `unknown` until reconciled. No success from missing evidence. A terminal refusal before launch may have no journal. Preserve prior attempts; never overwrite a conflicting receipt.
5. **Review.** Verify exact packet IDs, payload hashes, attempt, reservation, host, session, observer, method, controls and result. Bind receipt `grant_id=ID(grant packet)` and `grant_sha256=H(grant body)`; neither replaces the other. Apply independent native review and live settlement checks. A successful offline `Review` never authorizes repeating the effect.

### Receipt and evidence

`SandboxAttestation = {schema,grant_id,grant_sha256,attempt,reservation,host,session,started?,ended,outcome,controls,journal_head?,result?}`. `schema=nexum/sandbox-attestation/v1`. Require issue time ≥ `ended`. For `complete`: `not_before ≤ started ≤ ended < expires`, elapsed ≤ timeout, journal verified to independently retained `journal_head` with terminal `complete`, and matching verified result ref. `denied` means no launch, no `started` or result. `failed|cancelled|unknown` never satisfy a successful review. Require `started` for known launches and retain any available journal head. Enforce outcome and control checks even if a surrounding report says `ok`.

In this strict profile `required` is exactly the sorted list below. `controls` has one entry per name, same order, no omissions. Each is `{name,state,proof?}`. `applied` requires a proof; `failed` may include diagnostics; `unsupported|untested` must omit proof. **Only `applied` for every control can pass.** A provider declaration, a requested limit, or an absent failure is not an observation.

| Name(s) | Minimum condition for `applied` |
|---|---|
| `budget`, `models` | Fenced credit bounds and trusted accounting; no model channel for the first profile. |
| `cpu`, `memory`, `files`, `timeout` | Effective CPU quota, memory cap, open-file limit and enforced process-tree deadline checked against the grant. |
| `egress`, `environment`, `mounts` | Effective socket restriction, allowed environment names only, actual mounted paths, types and modes; no broader fallbacks. |
| `observer` | Matching authenticated activation, complete ordered journal and terminal head; not proof of file reads. |
| `region`, `tools` | Trusted placement evidence and enforceable tool mediation or provably closed operator profile. Otherwise unsupported. |

`proof` references exact `Observation` bytes: `{schema:"nexum/control-observation/v1",grant_id,session,name,adapter,observed_at,evidence:Ref}`. Match name, grant and session; allow only locally registered, versioned adapter IDs. Verify both refs and check the native evidence against actual limits. Require observations within the grant interval, no later than `ended`, with coverage of the whole relevant execution period. Unknown adapter, missing bytes, conflicting readback or incomplete coverage fail closed. Adapter-specific evidence schemas must be pinned before enabling each control; **no generic success adapter**. Protect logs and provider paths; export only approved commitments. Withheld evidence cannot produce a verified pass.

## 6. Failure policy, fixtures and rollout

`*contract.Failure{Code,Field,Detail}` supports `errors.As`. Branch on stable `Code` only. Validate in this order; report the first failure within a stage in wire order. Avoid raw sensitive bytes in diagnostics.

| Stage | Codes | Consumer behavior |
|---|---|---|
| Framing | `limit`, `malformed`, `unsupported_schema` | Reject before allocating or dispatching. |
| Anchor and key | `untrusted`, `rollback`, `fork`, `stale_head`, `revoked`, `inactive_key` | Withhold acceptance. On stale head refresh from the operator; on fork freeze and investigate. |
| Signature and context | `bad_packet`, `wrong_context`, `expired`, `digest_mismatch`, `conflict` | Reject. Never retry as unsigned. |
| Historical time | `missing_time`, `bad_time`, `outside_window` | No independently established interval, a failed proof, or a boundary violation. No fallback to signer time. `revoked` also covers blocked time keys. |
| Execution | `stale_lease`, `stale_fence`, `outside_grant`, `unsupported_control`, `missing_proof`, `control_mismatch`, `incomplete` | Deny start or withhold settlement. Preserve the signed outcome. |

### Reproducible examples

The [contract kit](README.md) contains compile-checked interfaces and exact binary-safe JSON fixtures. Run `GOWORK=off go test -count=1 -v ./...` from its module root. It pins Nexum v3.3.0 to match the published Speculum dependency. The fixture suite also reproduced identical bytes against the local Nexum working tree (base `fe0a8c7`, with uncommitted changes). This is a packet compatibility check, not qualification of the V3 cutover. Test-only identities are public and deterministic. **Never enroll them.** For the original live fixtures use `2026-12-20T12:08:00Z`; for the archive demo use `2026-12-20T12:40:00Z`, domain `lab.example`, scope `repo:demo`, audience `review.example`, and a one-hour local freshness cap.

| Fixture | Expected behavior |
|---|---|
| Fixture bootstrap | Independently pin the test root with ID `3b18148bc250cafc8217b71c66a368dcce18b694e0879b92fb522530e3883767` and floor `(1,945f2c4a80bd091392181fa508092c71e6c0d196890c035fb5008df487b5049d)`. |
| First four events | Three delegations, then reporter rotation. Head 4 = `1742d11620e33e81eb05aec216fef3e8bad2ed14e59f1478a7ffc1ae258d23ea`. |
| Report | 123 bytes. Packet ID `2f16e38073ab3bc52bcb50fe7099ba617db39547276363bd5211d80d3ee094e9`. A trailing newline breaks the ref. |
| Grant and denial | Valid issuer and host signatures. The host reports unsupported mounts and untested controls. **Deny**, even with valid signatures. External agreement, profile and reservation pins are synthetic, not admission evidence. |
| Later bundle | Event 5 tombstones the retired reporter. The new reporter remains current. After advancing to head 5, bundle 4 is a rollback. |

The executable reference verifies signed trust history at a pinned head, independent time brackets, detached byte commitments and grant/receipt linkage. Tests cover routine rotation, expiry, compromise, timestamp substitution, failure at the exact cutoff and a changed reservation fence. The kit does **not** provide a production clock service, durable floor store, root recovery system, host enforcement or complete native payload verification.

### Release gates

1. **A:** independent implementations agree on vectors. Reject cross-domain substitution, an unpinned bootstrap, same-sequence fork, stale checkpoint, retired/expired signer, signing-key reuse and concurrent stale floor update. Prove recovery after a crash between append and checkpoint. Retain satellite pins during shadow comparison.
2. **B:** Legatus reads old and new reports without changing the native verdict. Reject altered bytes, substituted audience, wrong task generation, wrong manifest and signed/unsigned downgrade. Vestigium rejects a missing predecessor and competing successors; Eventum rechecks affected evidence on revocation without dispatching twice. Publish independent vectors before requiring signatures.
3. **C:** start with a provisioned Linux test host. Prove denial before launch for unsupported controls; exercise cancellation, fence change between admission and launch, restart after ambiguous dispatch, late output, missing terminal journal and a claimed `applied` with mismatched evidence. Add a positive run only once the registered host adapters can produce all twelve checks. Until then use observation-only mode, never an enforcement badge.
4. **Adoption:** enable by domain and evidence kind, first read-only, then dual-write, then explicit `require_signed` / `require_enforced`. Roll back by stopping issuance and holding affected work, not by weakening verification. Keep existing witness wire identifiers, current keys and historical decoders. No repo deletion, key rotation or runtime activation is part of this draft.

**Release condition:** every archive-capable issuer must obtain and preserve the challenge set and receipts at issuance. Exercise at least two independently administered time services and a second verifier before production reliance. Verify clock error bounds, authenticated operator mappings, monotonic head persistence across restart, profile rotation, emergency block distribution and old-proof replay. Publish exact sources and vectors before turning on mandatory archival. Missing time proof must be visible and fail archive-required workflows.

**Deployment inputs still needed:** trusted operator and time-authority roster, independently measured clock error and freshness limits per domain, and the first provisioned host and evidence adapters. Historical verification is part of v1, not a later compatibility option.

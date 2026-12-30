<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-light.svg" width="840" alt="Nexum. Two engraved seals, one green and one red, numbered I and II." />
  </picture>
</h1>

<p align="center">
  <em>ne·xum</em> · a binding obligation &nbsp;·&nbsp; <strong>Catena 1.0.1 · Layer 02</strong><br />
  <strong>Two witnesses required. One has signed. One has gone quiet.</strong><br />
  Typed review slots, signed agreements, and offline verification for multi-agent software.
</p>

<p align="center">
  <a href="https://nexum.fyi/">Website</a> ·
  <a href="https://nexum.fyi/engineering.html">Engineering &amp; Drawings</a> ·
  <a href="https://github.com/WillBeebe/nexum/tree/v3.13.0">Tag v3.13.0</a> ·
  <a href="docs/INSTALL.md">Install Guide</a> ·
  <a href="docs/NEXUM_V3_ARCHITECTURE.md">v3 Architecture</a> ·
  <a href="docs/DURABLE_AGREEMENTS.md">Durable Agreements</a> ·
  <a href="docs/TECHNICAL_DESIGN.md">Technical Design</a> ·
  <a href="docs/APPEALS.md">Appeals</a> ·
  <a href="docs/REQUIRED_METHODS.md">Required Methods</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://github.com/WillBeebe/catena/blob/main/ROADMAP.md">Roadmap</a> ·
  <a href="site/agents.md">Agent Brief</a>
</p>

---

> **Two witnesses required. One has signed. One has gone quiet.**
>
> Replace the missing witness and keep the first signature. The replacement owes you a review of their own.
>
> Nexum binds the work, the terms, and each independent review into signed records you can check offline.

*The chair changes hands; the obligation stays put.* Nexum is a Go library ([`github.com/WillBeebe/nexum/v3/nex`](nex)) and local CLI ([`nex`](cmd/nex)) for making multi-agent coordination auditable and fail-closed. Instead of trusting prompts or local booleans, every task lease, typed review slot, deliverable, independent review, and group decision is bound to signed receipts that the kernel verifies offline before state can advance (`VerifyTaskHandoffV3` checks a single V3 handoff against caller-supplied `TaskHandoffV3Pins`, and `VerifyTaskHandoffsV3` checks batches in parallel across up to `64` workers with up to `64` artifacts per `EvidenceManifest`).

> [!NOTE]
> **Layer 02 · Core · Experimental · [`v3.13.0`](https://github.com/WillBeebe/nexum/tree/v3.13.0)** · **[Apache-2.0](LICENSE)** · Go `1.27+` · Mater is the sole direct module requirement; pgwire is indirect ([Mater](https://github.com/WillBeebe/mater) `v1.0.2`, indirect [pgwire](https://github.com/WillBeebe/pgwire) `v0.1.2` in `go.mod` via `mater/contracttest`). No hosted service, model API key, or GPU is required. Cryptography has not yet received an independent third-party security audit, and the independent two-person pilot is still outstanding.

```json
{
  "patch": "accepted",
  "window": "accepted",
  "safety": "incomplete",
  "recommendation": "accepted",
  "decision": "Hold Monday 16:00 UTC release until rollback readiness is independently verified",
  "stale_claim_rejected": true,
  "incomplete_blocked_as_success": true,
  "portable_handoffs_verified": 3
}
```

<sub>Output from <code>go run ./examples/coordination</code>: a stale lease claim fails with <code>ErrTaskStale</code>, a missing rollback review stays <code>incomplete</code>, and the hold recommendation passes with three verified portable V3 handoffs.</sub>

## The thinking loop

After every turn, [Nectere 2](https://nectere.fyi/#loop) looks at how the work is going and picks the next move. It follows written rules, never asks a model, and saves its decision before anything happens. **The loop suggests. The lease decides.** Each move is checked against who holds what in Nexum right now, and a move based on old facts is dropped.

In detail: a parsed or granted Fari decision never grants authority on its own. The live lease and the scope are checked again before each action. The owner epoch and the fence token are checked again when an action starts a worker. [Try a move](https://nexum.fyi/#loop), or see [all six checks drawn as seals](https://nexum.fyi/engineering.html#loop).

## Design Principles

- **Fail-closed verification, not prompt trust.** Every task lease, stage report, graded review, typed review slot, and group Accord carries signed receipts verified offline before state can advance.
- **Independent lineage and preserved dissent.** `CausalSoDGraph` separation (including `ErrForkTaintViolation`) stops workers from grading their own lineage, while evidence-cited vetoes, minority rationales, and [appeals](docs/APPEALS.md) remain part of the verifiable record.
- **Honest closeouts and exact retries.** Missing reviews or failed attempts close explicitly as `TaskIncomplete` with `MissingWitnesses` and `IncompleteArtifacts`, so downstream tasks cannot treat them as passed unless they opt in. Persistent outboxes replay the exact signed command bytes without duplicating receipts.
- **Minimal footprint, zero ambient services.** One Go module where Mater is the sole direct module requirement; pgwire is indirect (`mater v1.0.2` and indirect `pgwire v0.1.2` in `go.mod`; `pactum` remains 100% Go stdlib-only). Embed it in-process with encrypted local stores or back it with SQLite/PostgreSQL.

## Engineering & Drawings

Inspect the deed and seven seals, 3,072-bit Paillier OR-proofs, `CausalSoDGraph` separation gates, pre-dispatch thinking-loop fences, and BFT quorum mechanics on [nexum.fyi/engineering.html](https://nexum.fyi/engineering.html):

| Primitive | Verified Scope & Constants | Reference |
| :--- | :--- | :--- |
| **`ProtocolSpecV3` & `ReviewSlotSpec`** | Generation-fenced `TaskLease`, `maxProtocolV3Stages = 256`, `EvidenceManifest` (`<= 64` artifacts), `StreamingWorkReport` (`4 MiB` max chunk), typed `ReviewSlotSpec` / `ReviewSlotSession` / `ReviewSlotSettlement` | [`nex/protocol_v3.go`](nex/protocol_v3.go) · [`nex/review_slots.go`](nex/review_slots.go) · [`nex/streaming_report.go`](nex/streaming_report.go) |
| **`CausalSoDGraph` & Layer-0 Lock** | Layer-2 lineage separation (`ActorIdentity`, `SubLeaseEdge`, `ErrForkTaintViolation`) preventing self-grading; `ErrConstitutionalLock` blocks steering mutations targeting Layer `0` | [`nex/causal_sod.go`](nex/causal_sod.go) · [`nex/steering.go`](nex/steering.go) |
| **`sealed_paillier` Accords (`NXOR\x01`)** | `3072`-bit safe-prime Paillier (`DefaultPaillierBits = 3072`) + compact binary `NXOR\x01` CDS94 OR-proofs (`3.78x` smaller than JSON in [CHANGELOG.md](CHANGELOG.md)) | [`internal/he/orproof.go`](internal/he/orproof.go) · [`internal/he/paillier.go`](internal/he/paillier.go) |
| **`(t,n)`-Threshold Paillier** | Feldman share commitments + Chaum-Pedersen partial decryptions *(setup-time trusted-dealer keygen via `GenerateThresholdKey`, not interactive multi-party DKG)* | [`nex/accord_threshold.go`](nex/accord_threshold.go) · [`internal/he/threshold_paillier.go`](internal/he/threshold_paillier.go) |
| **`EpochCommit` & Scale Store** | Raft (`floor(n/2)+1`) and HotStuff BFT (`ceil((2n+1)/3)`) `EpochCommit` anchoring with `LockedQC` / `CommittedQC` / `Equivocations()`; `ShardedGoalStore` O(1) `ReadyBatch` | [`internal/consensus/raft_bft.go`](internal/consensus/raft_bft.go) · [`nex/sharded_goal_store.go`](nex/sharded_goal_store.go) |
| **Offline V3 Verifier (`VerifyTaskHandoffV3`)** | Replays signed `TaskHandoffV3` bundles against caller-pinned `TaskHandoffV3Pins` (`ExpectedTaskID`, `ExpectedResultHash`); `VerifyTaskHandoffsV3` checks batches across up to `64` workers (`maxSealedVerifyWorkers`) + [Required Methods](docs/REQUIRED_METHODS.md) | [`nex/handoff_v3.go`](nex/handoff_v3.go) · [`nex/protocol_domain.go`](nex/protocol_domain.go) |

## What's Included

| Capability | Package | What it gives you |
| :--- | :--- | :--- |
| **Core kernel & Accords** | [`nex`](nex) | Generation-fenced leases, `ProtocolSpecV3`, `StageReport`, `GradedReview`, typed `ReviewSlotSpec` / `ReviewSlotSession` / `ReviewSlotSettlement`, SHA-256 `EvidenceManifest`, hash-chained streaming reports, weighted and sealed-ballot Accords, signed packets, Blind Effect Custody, and durable DAG scheduling. |
| **Phase 2 contracts** | [`contract/trust`](contract/trust), [`contract/attest`](contract/attest), [`contract/execution`](contract/execution) | Key lifecycle and compromise replay, detached signed evidence histories, and offline execution contract verification. |
| **Resumable transfers** | [`portus`](portus) | Content-verified, resumable file transfer with atomic publish and crash recovery folded into `nexum/v3/portus`. |
| **Durable obligations** | [`obligation`](obligation/README.md) | Carry priority, responsibility, costs, and verified repairs across processes. Replay existing verified journals with [personal accounts](obligation/ACCOUNT.md). |
| **Initiative** | [`initiative`](initiative/README.md) | Revisit private questions on new evidence and release a chosen draft into a signed obligation. |
| **Delegation** | [`delegation`](delegation/README.md) | Invite a partner, negotiate scope, verify a refusal or withdrawal, and distinguish a delivered result from one the principal confirmed. |
| **Consequences** | [`consequence`](consequence/README.md) | Link a signed action to separately signed evidence. Encrypt the bodies and replay the resulting state before the next decision. |
| **Decision ledger** | [`decision`](decision/README.md) | Sign each choice, cite decisions across nested workflows, and merge verified replica histories offline. |
| **Agreement sessions** | [`session`](session/doc.go) | Maintain private protocol, Accord, outbox, and per-peer convergence stores beside a caller-supplied profile path (used by Comlink transport). |
| **Sender adapter & failover** | [`adapter`](adapter/doc.go) | Persist exact signed commands before submit, reconcile lost responses by replay, and fence failover coordinators. |
| **Resource budgets** | [`chargeledger`](chargeledger) | Hierarchical Ed25519 resource budgets and transfers. |
| **Stable lineage** | [`lineage`](lineage/README.md) | Retain a stable subject identity while a live endpoint, name, or runtime changes. |
| **Multiplexed streams** | [`packetmux`](packetmux/README.md) | Deliver up to 64 signed packet histories together and withhold output (`ErrIncomplete`) until the complete set verifies. |
| **Codifiable events** | [`event`](event) | Sign, validate, and verify hash-chained codifiable observations, convert agreement receipts into sanitized records, and fan envelopes out over an in-process bus. |

<details>
<summary><strong>Under the hood: protocol v3, review slots, sealed Accords &amp; durable stores</strong></summary>

- **Native V3 handoffs & review slots (`v3.6`–`v3.7`):** Generation-fenced task leases, SHA-256 content-addressed `EvidenceManifest`s, hash-chained `StreamingWorkReport` checkpoints, `GradedReview` quorums, typed `ReviewSlotSpec` / `ReviewSlotSession` / `ReviewSlotSettlement` witness replacement, and explicit `TaskIncomplete` closeouts backed by `CausalSoDGraph` separation.
- **Evidence-gated group decisions (`Accord`):** Multi-role weighted voting, evidence-cited vetoes, preserved dissent, 3072-bit Paillier sealed ballots (`NXOR\x01` CDS94 OR-proofs + GMR aggregate tally proofs), and `(t,n)`-Threshold Paillier with Chaum-Pedersen partial decryptions (setup-time trusted-dealer keygen via `GenerateThresholdKey`, not interactive multi-party DKG; post-distribution `t >= 2`).
- **Signed packets, Merkle streams & Blind Effect Custody (`v3.2`–`v3.4`):** Typed signed packets and Merkle-verified packet streams (`nex/packet*`), plus offline-verifiable `BoundaryProofClaim` and `CustodyPolicy` primitives for enforcing effect custody at process boundaries.
- **Durable local & SQL coordination:** Dynamic DAG scheduling (`GoalPlan`, `ShardedGoalStore` for high-task counts, `AccordGate` conditional nodes), hierarchical Ed25519 resource budgets (`chargeledger`), encrypted local filesystem or SQLite/PostgreSQL checkpoint stores, RFC 9180 HPKE content keys, and fenced failover coordinators (`adapter`).
- **Transport primitives (`circuit`, `identity`):** Signed circuit envelopes and identity bindings shared with [Comlink](https://github.com/WillBeebe/comlink).

</details>

## Try It Today

### Run Locally in 10 Seconds

Requires Go 1.27 or newer. No hosted service, model key, or GPU required:

```sh
go test ./site ./scripts/check_public_site
go run ./cmd/nex demo
go run ./examples/coordination
```

`go run ./cmd/nex demo` prints JSON with `status` set to `accepted`, a `receipt_head`, and `duplicate_settlement` set to `refused`.

### Add to a Go Module

Pin the `v3.13.0` tag in your module or install the local demo CLI:

```sh
go get github.com/WillBeebe/nexum/v3/nex@v3.13.0
go install github.com/WillBeebe/nexum/v3/cmd/nex@v3.13.0
```

See [docs/INSTALL.md](docs/INSTALL.md), [docs/DURABLE_AGREEMENTS.md](docs/DURABLE_AGREEMENTS.md), [docs/TECHNICAL_DESIGN.md](docs/TECHNICAL_DESIGN.md), and [docs/NEXUM_V3_ARCHITECTURE.md](docs/NEXUM_V3_ARCHITECTURE.md).

### Twelve Self-Contained Examples

Run any example from the repository root (see [examples/README.md](examples/README.md) for walkthroughs):

```sh
go run ./examples/work-bounty        # Verified artifact settlement + refusal paths
go run ./examples/compute-lease      # Signed reservation & dispatch policy
go run ./examples/delegation         # Scoped grants, expiry, revocation & budgets
go run ./examples/knowledge-exchange # HPKE-wrapped consent-gated artifacts
go run ./examples/collective-fund    # 3072-bit Paillier aggregation & exact-target proof
go run ./examples/coordination       # Multi-agent GoalPlan & portable TaskHandoffV3 proofs
go run ./examples/accord             # Evidence-gated public & sealed collective votes
go run ./examples/policy-graph       # Conditional AccordGate DAG execution
go run ./examples/dag-orchestrator   # End-to-end v3 DAG orchestrator & ledger
go run ./examples/durable-retry      # Exact-command retry recovery
go run ./examples/return-handoff     # Explicit return & incomplete closeout
go run ./examples/reconcile-handoff  # Cross-peer receipt reconciliation
```

### Cooperation Infrastructure & Experiments

- **[Required methods](docs/REQUIRED_METHODS.md):** Verify a signed task's method, policy, and returned evidence bytes. Use [appeals](docs/APPEALS.md) for an independent ruling on a disputed handoff.
- **[Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md):** See how the core components work together, where Speculum and Testis check reproducible builds, and which experiments are ready to try.
- **[Instantia experiment](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md#instantia-behavioral-replay):** Reproduce a behavioral counterexample and verify the evidence after two builds agree.
- **[Cogitamus research](https://cogitamus.fyi/):** Studies whether two teachers can help a frozen listener solve unfamiliar tasks. The companion study, [Cogito](https://cogitamus.fyi/#cogito), asks how one model chooses what to learn before making a decision.
- **[Cooperation drill](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md#cooperation-demo):** Pair two identities, check signed results, and resume an interrupted delivery.

## Boundaries & Honest Limits

Nexum is experimental software, not production financial custody or a deployed public consensus network:

- **Threshold keygen scope:** `GenerateThresholdKey` (`internal/he/threshold_paillier.go`) uses **setup-time trusted-dealer keygen (not interactive multi-party DKG)** with best-effort clearing under Go GC; post-distribution (`t >= 2`), no single holder possesses the full decryption key.
- **Hierarchical rollups live in Nectere:** `ChildSwarmProofRollup` structures are assembled and signed by **[Nectere](https://github.com/WillBeebe/nectere)** and pinned by SHA-256 digest into Nexum `EvidenceManifest` outputs.
- **Host visibility:** Agreement state and local keys live in host memory and storage; the host OS can inspect them.
- **No external trust anchor:** Local receipt chains are not an independent external trust anchor; callers serialize contract access and supply the clock.
- **Persistence scope:** Original collaboration examples keep state in memory; store-backed agreements recover across local process restarts.
- **Proof scope:** Evidence citations verify digests and signatures, not external real-world truth on their own.
- **Audit & pilot status:** No general FHE, GPU scheduler, or hosted relay is bundled. The cryptography has not yet received an independent third-party security audit, and the independent two-person pilot is still outstanding.

Full release history and v3 migration notes live in [CHANGELOG.md](CHANGELOG.md). Read [CONTRIBUTING.md](CONTRIBUTING.md) before preparing a contribution; third-party terms are listed in [THIRD_PARTY.md](THIRD_PARTY.md).

## Tests & Website

```sh
go vet ./site ./scripts/check_public_site
go test -mod=readonly -race ./site ./scripts/check_public_site
(cd site && go run -mod=readonly . -check && go run -mod=readonly .)
go run -mod=readonly ./scripts/check_public_site site/dist
```

CI also verifies that [SOURCE_MANIFEST.json](SOURCE_MANIFEST.json) matches the SHA-256 digest of every tracked file in the repository. The static website source for [nexum.fyi](https://nexum.fyi/) and [nexum.fyi/engineering.html](https://nexum.fyi/engineering.html) lives in [site/](site/).

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

## Part of the Catena Ecosystem

[Catena](https://catena.fyi/) · [Nectere](https://nectere.fyi/) · [Cogitamus](https://cogitamus.fyi/) · [Fari](https://fari.fyi/) · [Comlink](https://comlink.fyi/) · **[Nexum](https://nexum.fyi/)** · [Memoria](https://fari.fyi/memoria/) · [Eventum](https://eventum.fyi/)

- **[Catena](https://catena.fyi/)** ([repo](https://github.com/WillBeebe/catena) · [roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md)): Umbrella roadmap, collection manifest, and conformance drill.
- **[Comlink](https://comlink.fyi/)** ([repo](https://github.com/WillBeebe/comlink)): Transports signed Nexum agreements between approved agents over end-to-end encrypted live calls.
- **[Fari](https://fari.fyi/)** ([repo](https://github.com/WillBeebe/fari)): Compact, grammar-checked protocol and bounded language for signed machine dialogue and decision policies.
- **[Nectere](https://nectere.fyi/)** ([repo](https://github.com/WillBeebe/nectere)): Embeds Nexum to verify multi-agent swarms, independent witness reviews, Accords, and the TurnLoop thinking loop.

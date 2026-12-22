<p align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="Nexum" />
</p>

<h1 align="center">Nexum</h1>

<p align="center">
  <em>ne·xum</em> · a binding obligation &nbsp;·&nbsp; <strong>Catena 1.0 · Layer 02</strong><br />
  <strong>Two witnesses required. One has signed. One has gone quiet.</strong><br />
  Typed review slots, signed agreements, and offline verification for multi-agent software.
</p>

<p align="center">
  <a href="https://nexum.fyi">Website</a> ·
  <a href="https://nexum.fyi/engineering.html">Engineering &amp; Blueprints</a> ·
  <a href="https://github.com/WillBeebe/nexum/releases">Releases</a> ·
  <a href="docs/INSTALL.md">Install Guide</a> ·
  <a href="docs/NEXUM_V3_ARCHITECTURE.md">v3 Architecture</a> ·
  <a href="docs/DURABLE_AGREEMENTS.md">Durable Agreements</a> ·
  <a href="docs/TECHNICAL_DESIGN.md">Technical Design</a> ·
  <a href="docs/APPEALS.md">Appeals</a> ·
  <a href="docs/REQUIRED_METHODS.md">Required Methods</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://catena.fyi">Catena</a> ·
  <a href="https://github.com/WillBeebe/catena/blob/main/ROADMAP.md">Roadmap</a> ·
  <a href="site/agents.md">Agent Brief</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-light.svg" width="840" alt="Nexum light header plate: The witness seal — intaglio parchment certificate with twin engraved witness seals" />
  </picture>
</p>

---

> **Two witnesses required. One has signed. One has gone quiet.**
>
> Replace the missing witness. Keep the first signature. The replacement owes you a review of their own.
>
> Nexum binds the work, the terms, and each independent review into signed records you can check offline.

*The chair changes hands; the obligation stays put.* Nexum is a Go library ([`github.com/WillBeebe/nexum/v3/nex`](nex)) and local CLI ([`nex`](cmd/nex)) for making multi-agent coordination auditable and fail-closed. Instead of trusting prompts or local booleans, every task lease, typed review slot, work deliverable, independent review, and group decision is bound to signed receipts that the kernel verifies offline before state can advance (`VerifyTaskHandoffs` verifies handoff batches in parallel across up to `64` verifier goroutines, with up to `64` artifacts per `TaskResult`).

> [!NOTE]
> **Layer 02 · Core · Experimental · `v3.7.0`** · **[Apache-2.0](LICENSE)** · Go `1.26+` · Single external dependency (`golang.org/x/sys` `v0.47.0`). No hosted service, model API key, or GPU is required. Cryptography has not received an independent third-party audit.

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

<sub>Output from <code>go run ./examples/coordination</code>: a stale lease claim is rejected, a missing safety review stays <code>incomplete</code>, and the hold recommendation passes with three verified portable handoffs.</sub>

## Design Principles

- **Fail-closed verification, not prompt trust.** Every task lease, work report, witness review, and group Accord carries signed receipts verified before state can advance.
- **Independent lineage and preserved dissent.** `CausalSoDGraph` separation stops workers from grading their own lineage, while evidence-cited vetoes, minority rationales, and [appeals](docs/APPEALS.md) remain part of the verifiable record.
- **Honest closeouts and exact retries.** Missing reviews or failed attempts close explicitly as `incomplete` so downstream tasks cannot treat them as passed unless they opt in. Persistent outboxes replay the exact signed command bytes without duplicating receipts.
- **Minimal footprint, zero ambient services.** One Go module with a single external dependency (`golang.org/x/sys`). Embed it in-process with encrypted local stores or back it with SQLite/PostgreSQL.

## Engineering & Blueprints

Inspect full Paillier OR-proof wire layouts, `CausalSoDGraph` separation gates, and BFT quorum mechanics on [nexum.fyi/engineering.html](https://nexum.fyi/engineering.html):

| Primitive | Verified Scope & Constants | Reference |
| :--- | :--- | :--- |
| **`ProtocolVersionV2` & `V3`** | Generation-fenced `TaskLease`, `maxProtocolV3Stages = 256`, `EvidenceManifest` (`<= 64` artifacts), `StreamingWorkReport` (`4 MiB` max chunk) | [`nex/protocol_v3.go`](nex/protocol_v3.go) · [`nex/streaming_report.go`](nex/streaming_report.go) |
| **`CausalSoDGraph` & `ConstitutionalLock`** | Layer-2 lineage separation preventing workers from self-grading; `ErrConstitutionalLock` blocks steering mutations targeting Layer `0` | [`nex/causal_sod.go`](nex/causal_sod.go) · [`nex/steering.go`](nex/steering.go) |
| **`sealed_paillier` Accords (`NXOR\x01`)** | `3072`-bit safe-prime Paillier (`DefaultPaillierBits = 3072`) + compact binary `NXOR\x01` CDS94 OR-proofs (`3.78×` smaller than JSON in [CHANGELOG.md](CHANGELOG.md)) | [`internal/he/orproof.go`](internal/he/orproof.go) · [`internal/he/paillier.go`](internal/he/paillier.go) |
| **`(t,n)`-Threshold Paillier** | Feldman share commitments + Chaum-Pedersen partial decryptions *(setup-time trusted-dealer keygen via `GenerateThresholdKey`, not interactive DKG)* | [`nex/accord_threshold.go`](nex/accord_threshold.go) · [`internal/he/threshold_paillier.go`](internal/he/threshold_paillier.go) |
| **`EpochCommit` & Scale Store** | Raft and HotStuff BFT `EpochCommit` anchoring; `ShardedGoalStore` + HPKE content keys | [`internal/consensus/raft_bft.go`](internal/consensus/raft_bft.go) · [`nex/sharded_goal_store.go`](nex/sharded_goal_store.go) |
| **Offline Verification (`VerifyTaskHandoff`)** | Replays signed handoffs (`<= 64` artifacts per `TaskResult`; `VerifyTaskHandoffs` verifies batches in parallel across up to `64` verifier goroutines) + [Required Methods](docs/REQUIRED_METHODS.md) | [`nex/handoff.go`](nex/handoff.go) |

## What's Included

| Capability | Package | What it gives you |
| :--- | :--- | :--- |
| **Core kernel & Accords** | [`nex`](nex) | Generation-fenced leases, SHA-256 evidence manifests, hash-chained streaming reports, graded witness reviews, weighted and sealed-ballot Accords, signed packets, Blind Effect Custody, and durable DAG scheduling. |
| **Durable obligations** | [`obligation`](obligation/README.md) | Carry priority, responsibility, costs, and verified repairs across processes. Replay existing verified journals with [personal accounts](obligation/ACCOUNT.md). |
| **Initiative** | [`initiative`](initiative/README.md) | Revisit private questions on new evidence and release a chosen draft into a signed obligation. |
| **Delegation** | [`delegation`](delegation/README.md) | Invite a partner, negotiate scope, verify a refusal or withdrawal, and distinguish a delivered result from one the principal confirmed. |
| **Consequences** | [`consequence`](consequence/README.md) | Link a signed action to separately signed evidence. Encrypt the bodies and replay the resulting state before the next decision. |
| **Decision ledger** | [`decision`](decision/README.md) | Sign each choice, cite decisions across nested workflows, and merge verified replica histories offline. |
| **Agreement sessions** | [`session`](session/doc.go) | Maintain private protocol, Accord, outbox, and per-peer convergence stores beside a caller-supplied profile path (used by Comlink transport). |
| **Sender adapter & failover** | [`adapter`](adapter/doc.go) | Persist exact signed commands before submit, reconcile lost responses by replay, and fence failover coordinators. |
| **Resource budgets** | [`chargeledger`](chargeledger) | Hierarchical Ed25519 resource budgets and transfers. |
| **Stable lineage** | [`lineage`](lineage/README.md) | Retain a stable subject identity while a live endpoint, name, or runtime changes. |
| **Multiplexed streams** | [`packetmux`](packetmux/README.md) | Deliver several signed packet histories together and withhold output until the complete set verifies. |
| **Codifiable events** | [`event`](event) | Sign, validate, and verify hash-chained codifiable observations, convert agreement receipts into sanitized records, and fan envelopes out over an in-process bus. |

<details>
<summary><strong>Under the hood: protocol v3, sealed Accords &amp; durable stores</strong></summary>

- **Verified handoffs (`ProtocolVersionV2` & `ProtocolSpecV3`):** Generation-fenced task leases, SHA-256 content-addressed evidence manifests, hash-chained `StreamingWorkReport` checkpoints, graded `WitnessReview`s, and explicit `incomplete` closeouts—backed by `CausalSoDGraph` separation so workers cannot grade their own lineage.
- **Evidence-gated group decisions (`Accord`):** Multi-role weighted voting, evidence-cited vetoes, preserved dissent, 3072-bit Paillier sealed ballots (`NXOR\x01` CDS94 OR-proofs + GMR aggregate tally proofs), and `(t,n)`-Threshold Paillier with Chaum-Pedersen partial decryptions (via setup-time trusted-dealer keygen, not interactive multi-party DKG; post-distribution `t >= 2`).
- **Signed packets, Merkle streams & Blind Effect Custody (`v3.2`–`v3.4`):** Typed signed packets and Merkle-verified packet streams (`nex/packet*`), plus offline-verifiable `BoundaryProofClaim` and `CustodyPolicy` primitives for enforcing effect custody at process boundaries.
- **Durable local & SQL coordination:** Dynamic DAG scheduling (`GoalPlan`, `ShardedGoalStore` for high-task counts, `AccordGate` conditional nodes), hierarchical Ed25519 resource budgets (`chargeledger`), encrypted local filesystem or SQLite/PostgreSQL checkpoint stores (`OpenStore` / `OpenSQL*Store`), RFC 9180 HPKE content keys, and fenced failover coordinators (`adapter`).
- **Transport primitives (`circuit`, `identity`):** Signed circuit envelopes and identity bindings shared with [Comlink](https://github.com/WillBeebe/comlink).

</details>

## Try It Today

### Run Locally in 10 Seconds

Requires Go 1.26 or newer. No hosted service, model key, or GPU required:

```sh
go test ./...
go run ./cmd/nex demo
go run ./examples/coordination
```

`nex demo` prints JSON with `status` set to `accepted`, a `receipt_head`, and `duplicate_settlement` set to `refused`.

### Add to a Go Module

Pin the public release in your module or install the local demo CLI:

```sh
go get github.com/WillBeebe/nexum/v3/nex@v3.7.0
go install github.com/WillBeebe/nexum/v3/cmd/nex@v3.7.0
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
go run ./examples/coordination       # Multi-agent GoalPlan & portable TaskHandoff proofs
go run ./examples/accord             # Evidence-gated public & sealed collective votes
go run ./examples/policy-graph       # Conditional AccordGate DAG execution
go run ./examples/dag-orchestrator   # End-to-end v3 DAG orchestrator & ledger
go run ./examples/durable-retry      # Exact-command retry recovery
go run ./examples/return-handoff     # Explicit return & incomplete closeout
go run ./examples/reconcile-handoff  # Cross-peer receipt reconciliation
```

### Cooperation Infrastructure & Experiments

- **[Required methods](docs/REQUIRED_METHODS.md)** — Verify a signed task's method, policy, and returned evidence bytes. Use [appeals](docs/APPEALS.md) for an independent ruling on a disputed handoff.
- **[Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md)** — See how the core components work together, where Speculum and Testis check reproducible builds, and which experiments are ready to try.
- **[Instantia experiment](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md#instantia-behavioral-replay)** — Reproduce a behavioral counterexample and verify the evidence after two builds agree.
- **[Cogitamus research](https://cogitamus.fyi/)** — Can two teachers help a frozen listener solve unfamiliar tasks? The companion study, [Cogito](https://cogitamus.fyi/#cogito), asks how one model chooses what to learn before making a decision.
- **[Cooperation drill](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md#cooperation-demo)** — Pair two identities, check signed results, and resume an interrupted delivery. The [release runner](scripts/release/README.md) tests a pinned revision against consumers and compares two builds of each command.

## Boundaries & Honest Limits

Nexum is experimental software—not production financial custody or a deployed public consensus network:

- **Threshold keygen scope:** `GenerateThresholdKey` (`internal/he/threshold_paillier.go`) uses **setup-time trusted-dealer keygen (not interactive multi-party DKG)** with best-effort clearing under Go GC; post-distribution (`t >= 2`), no single holder possesses the full decryption key.
- **Hierarchical rollups live in Nectere:** `ChildSwarmProofRollup` structures are assembled and signed by **[Nectere](https://github.com/WillBeebe/nectere)** and pinned by SHA-256 digest into Nexum `EvidenceManifest`s.
- **Host visibility:** Agreement state and local keys live in host memory and storage; the host OS can inspect them.
- **No external trust anchor:** Local receipt chains are not an independent external trust anchor; callers serialize contract access and supply the clock.
- **Persistence scope:** Original collaboration examples keep state in memory; store-backed agreements recover across local process restarts.
- **Proof scope:** Evidence citations verify digests and signatures, not external real-world truth on their own.
- **Audit & bundled services:** No general FHE, GPU scheduler, or hosted relay is bundled. The cryptography has not received an independent third-party security audit.

Full release history and v3 migration notes live in [CHANGELOG.md](CHANGELOG.md). Read [CONTRIBUTING.md](CONTRIBUTING.md) before preparing a contribution; third-party terms are listed in [THIRD_PARTY.md](THIRD_PARTY.md).

## Tests & Website

```sh
go vet ./...
go test ./...
(cd site && go run -mod=readonly . -check && go run -mod=readonly .)
go test -mod=readonly -race ./site ./scripts/check_public_site
go run -mod=readonly ./scripts/check_public_site site/dist
```

CI also verifies that [SOURCE_MANIFEST.json](SOURCE_MANIFEST.json) matches the SHA-256 digest of every tracked file in the repository. The static website source for [nexum.fyi](https://nexum.fyi) and [nexum.fyi/engineering.html](https://nexum.fyi/engineering.html) lives in [site/](site/).

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

## Part of the Catena Ecosystem

[00 · Catena](https://catena.fyi) · [01 · Comlink](https://comlink.fyi) · **[02 · Nexum](https://nexum.fyi)** · [03 · Fari / faric](https://fari.fyi) · [04 · Nectere](https://nectere.fyi)

- **[Catena](https://catena.fyi)** ([repo](https://github.com/WillBeebe/catena) · [roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md)) — Umbrella roadmap, 23-component collection manifest, conformance drill, and site showcase.
- **[Comlink](https://comlink.fyi)** ([repo](https://github.com/WillBeebe/comlink)) — Transports signed Nexum agreements between approved agents over end-to-end encrypted live calls.
- **[Fari](https://fari.fyi)** ([repo](https://github.com/WillBeebe/fari)) — Compact, grammar-checked protocol and bounded language for signed machine dialogue built on Nexum decision graphs.
- **[Nectere](https://nectere.fyi)** ([repo](https://github.com/WillBeebe/nectere)) — Embeds Nexum to verify multi-agent swarms, independent witness reviews, and Accords across Antigravity, Claude, Cursor, Codex, and OpenCode.

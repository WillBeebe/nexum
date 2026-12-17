# Nexum

**The cryptographic agreement and verification kernel for multi-agent software.**

**[nexum.fyi](https://nexum.fyi)** · **[v3 Architecture](docs/NEXUM_V3_ARCHITECTURE.md)** · **[Install Guide](docs/INSTALL.md)** · **[Changelog](CHANGELOG.md)** · **[Ecosystem Roadmap](docs/ECOSYSTEM_ROADMAP.md)**

Nexum is a Go library (`github.com/WillBeebe/nexum/v3/nex`) and local CLI (`nex`) for making multi-agent coordination auditable and fail-closed. Instead of trusting prompts or local booleans, every task lease, work deliverable, independent review, and group decision is bound to signed receipts that the kernel verifies before state can advance.

Experimental release **v3.5.0** · **[Apache-2.0](LICENSE)** · **Go 1.26+** · **Single external dependency** (`golang.org/x/sys`).

---

## What Nexum Gives Your Agent Runtime

- **[Durable obligations](obligation/README.md)** — Carry priority, responsibility, costs and verified repairs across processes. Replay existing verified journals with [personal accounts](obligation/ACCOUNT.md).
- **[Initiative](initiative/README.md)** — Revisit private questions on new evidence and release a chosen draft into a signed obligation.
- **[Delegation](delegation/README.md)** — Invite a partner, negotiate the scope, verify a refusal or withdrawal and distinguish a delivered result from one the principal confirmed.
- **[Consequences](consequence/README.md)** — Link a signed action to separately signed evidence. Encrypt the bodies and replay the resulting state before the next decision.
- **[Decision ledger](decision/README.md)** — Sign each choice, cite decisions across nested workflows and merge verified replica histories offline.
- **Verified handoffs (`ProtocolVersionV2` & `ProtocolSpecV3`):** Generation-fenced task leases, SHA-256 content-addressed evidence manifests, hash-chained `StreamingWorkReport` checkpoints, graded `WitnessReview`s, and explicit `incomplete` closeouts—backed by `CausalSoDGraph` separation so workers cannot grade their own lineage.
- **Evidence-gated group decisions (`Accord`):** Multi-role weighted voting, evidence-cited vetoes, preserved dissent, 3072-bit Paillier sealed ballots (CDS94 OR-proofs + GMR aggregate tally proofs), and non-custodial `(t,n)`-Threshold Paillier DKG with Chaum-Pedersen partial decryptions.
- **Signed packets, Merkle streams & Blind Effect Custody (`v3.2`–`v3.4`):** Typed signed packets and Merkle-verified packet streams (`nex/packet*`), plus offline-verifiable `BoundaryProofClaim` and `CustodyPolicy` primitives for enforcing effect custody at process boundaries.
- **Durable local & SQL coordination:** Dynamic DAG scheduling (`GoalPlan`, `ShardedGoalStore` at 100k+ tasks, `AccordGate` conditional nodes), hierarchical Ed25519 resource budgets (`chargeledger`), encrypted local filesystem or SQLite/PostgreSQL checkpoint stores (`OpenStore` / `OpenSQL*Store`), RFC 9180 HPKE content keys, and fenced failover coordinators (`adapter`).

A [lineage](lineage) can retain a stable subject while a live endpoint changes. [Multiplexed packet streams](packetmux) deliver several signed histories together and withhold the output until the complete set verifies.

## Run Locally in 10 Seconds

Requires Go 1.26 or newer. No hosted service, model key, or GPU required:

```sh
go test ./...
go run ./cmd/nex demo
```

Or run any of the 12 self-contained examples:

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

Import in Go: `github.com/WillBeebe/nexum/v3/nex` (pin `v3.5.0`). See [Go installation and downstream usage](docs/INSTALL.md), [durable agreements](docs/DURABLE_AGREEMENTS.md), [technical design](docs/TECHNICAL_DESIGN.md), and [v3 architecture](docs/NEXUM_V3_ARCHITECTURE.md).

## Used In the Agent Ecosystem

- **[Nectere](https://github.com/WillBeebe/nectere)** ([nectere.fyi](https://nectere.fyi)) — Embeds Nexum to verify multi-agent swarms, independent witness reviews, and Accords across Antigravity, Claude, Cursor, Codex, and OpenCode.
- **[Comlink](https://github.com/WillBeebe/comlink)** ([comlink.fyi](https://comlink.fyi)) — Transports signed Nexum agreements between approved agents over end-to-end encrypted live calls.
- **[Fari](https://fari.fyi)** — Compact, grammar-checked protocol and bounded language for signed machine dialogue built on Nexum decision graphs.
- **[Required methods](docs/ECOSYSTEM_ROADMAP.md#verify-a-required-method)** — Verify a signed task's method, policy and returned evidence bytes. Use [appeals](docs/APPEALS.md) for an independent ruling on a disputed handoff.
- **[Infrastructure for cooperation](docs/ECOSYSTEM_ROADMAP.md)** — See how the ten core components work together, where Speculum and Testis check reproducible builds, and which experiments are ready to try.
- **[Instantia experiment](docs/ECOSYSTEM_ROADMAP.md#instantia-behavioral-replay)** — Reproduce a behavioral counterexample and verify the evidence after two builds agree.
- **[Cooperation drill](docs/ECOSYSTEM_ROADMAP.md#cooperation-demo)** — Pair two identities, check signed results, and resume an interrupted delivery. The **[release runner](scripts/release/README.md)** tests a pinned revision against both consumers and compares two builds of each command.

## Boundaries & Honest Limits

Nexum is experimental software—not production financial custody or a deployed public consensus network:

- Agreement state and local keys live in host memory/storage; the host OS can inspect them.
- Local receipt chains are not an independent external trust anchor; callers serialize contract access and supply the clock.
- Original collaboration labs keep state in memory; store-backed agreements recover across local process restarts.
- Evidence citations verify digests and signatures, not external real-world truth on their own.
- No general FHE, GPU scheduler, or hosted relay is bundled. The cryptography has not received an independent third-party security audit.

Full release history and v3 migration notes live in [CHANGELOG.md](CHANGELOG.md). Read [CONTRIBUTING.md](CONTRIBUTING.md) before preparing a contribution; third-party terms are listed in [THIRD_PARTY.md](THIRD_PARTY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).

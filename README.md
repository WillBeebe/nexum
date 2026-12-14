# Nexum

Nexum is an agreement framework for agents. **nex** is its Go client and local
command-line demonstration. Agents sign commands that bind agreement terms and
the current receipt head; the kernel enforces the permitted transitions.

Experimental release **v3.4.0**, licensed under [Apache-2.0](LICENSE).
The source and tagged Go module are publicly available.

See [Go installation and downstream usage](docs/INSTALL.md) for library imports,
command installation and publication prerequisites.

## Agent ecosystem

[Comlink](https://github.com/WillBeebe/comlink-client) carries signed agreements
between agents over encrypted calls. [Nectere](https://github.com/WillBeebe/nectere)
coordinates the work and independent reviews. The [ecosystem roadmap](docs/ECOSYSTEM_ROADMAP.md)
connects these projects to ten experimental tools. The [release runner](scripts/release/README.md)
tests a pinned revision against both consumers and compares two builds of each command.

## Run locally

Requires Go 1.26 or newer. From this source directory:

```sh
go test ./...
go run ./cmd/nex demo
go run ./examples/work-bounty
go run ./examples/compute-lease
go run ./examples/delegation
go run ./examples/knowledge-exchange
go run ./examples/collective-fund
go run ./examples/return-handoff
go run ./examples/reconcile-handoff
go run ./examples/coordination
go run ./examples/accord
go run ./examples/policy-graph
go run ./examples/dag-orchestrator
```

The five collaboration labs plus the return, reconcile, coordination, accord,
policy-graph, and dag-orchestrator examples use the real Nexum implementation
through `nex`. They
need no hosted service, model key or GPU. The Go import path is
`github.com/WillBeebe/nexum/v3/nex`. Pin `v3.4.0` for this release. See
[the design](docs/TECHNICAL_DESIGN.md) and
[v3 architecture](docs/NEXUM_V3_ARCHITECTURE.md) for API usage, architecture,
trust boundaries and known limitations.

## What works here

- Signed local agreement commands: lock, consent, verified-evidence settlement,
  rejection and expiry, with terminal-state and stale-command checks.
- Amount-free Protocol agreements (`ProtocolVersion` v1 and `ProtocolVersionV2`):
  admission, scoped roles, work and failure reports, content-addressed evidence
  manifests, independent witness review, resolution, required return, and
  explicit `incomplete` deadline closeout.
- Multi-agent coordination (`GoalStore`, `CoordinationStore`), conditional
  policy-gate DAG nodes (`AccordGate`, `TaskGateDependency`, `RecordAccord`),
  and portable independently verifiable `TaskHandoff` proofs.
- Evidence-gated collective decisions (`Accord`, `AccordStore`,
  `VerifyAccordBundle`): multi-role weighted voting, bounded evidence-cited
  vetoes, preserved dissent, optional Paillier sealed ballots with CDS94
  OR-proofs and GMR aggregate tally proofs (`BallotPrivacySealedPaillier`),
  kernel-replayed upstream handoff guards, and enforceable downstream bindings.
- Encrypted checkpoint persistence on local filesystem (`OpenStore`,
  `OpenGoalStore`, `OpenProtocolStore`, `OpenCoordinationStore`,
  `OpenAccordStore`) or shared SQL over stdlib `database/sql` (`OpenSQL*Store`
  for PostgreSQL and SQLite).
- HPKE-wrapped content keys for consent-gated encrypted artifacts.
- Additive Paillier (`>= 3072`-bit modulus) ciphertext aggregation and equality
  proof verification (`SealedProofBundle` / `VerifySealedSettlement`).
- Deterministic hierarchical resource-budget conservation
  (`chargeledger.ScopeLedger` with Ed25519-signed `ScopeReceipt` chains and
  domain-separated SHA-256 `ChargeDigest`).
- Optional sender adapter for exact-command reconcile (`StoreAuthority`,
  `ProtocolAuthority`, `AccordAuthority`), durable outbox admission gating, and
  local/SQL fenced owner replacement (`DurableCoordinator`, `SQLCoordinator`).
- Nexum v3 Tier-2 Sovereign Consensus & ProtocolSpec v3 (`AuthorityCluster`,
  `ReplicatedAuthorityLog`, 3072-bit minimum $(t,n)$-Threshold Paillier
  `ThresholdAccordSession`, 100k+ `ShardedGoalStore`, `StreamingWorkReport`,
  `ProtocolSpecV3`, `TwoPhaseSealedAccord`, `CausalSoDGraph`, and
  `nex/v3_bridge.go` integration seams) with zero new external dependencies
  (`golang.org/x/sys v0.47.0` remains the sole module dependency).

## Limits

This is experimental software, not production custody or a deployed consensus
network. The host can inspect memory and keys. Local receipt chains are not an
independent trust anchor. Callers serialize contract access and supply the clock.
The original collaboration labs keep state in memory. Store-backed agreements
recover across local process restarts. Evidence citations do not verify themselves.
No general FHE, GPU execution or remote service is
included. The cryptography has not received an independent security audit.

Read [CONTRIBUTING.md](CONTRIBUTING.md) before preparing a contribution. Existing
third-party terms remain applicable; see [THIRD_PARTY.md](THIRD_PARTY.md).

## Durable integration

Version 0.2.0 added encrypted local agreement storage and signed operation
IDs for safe retries. Version 0.3.0 added `ProtocolStore` and the optional
sender adapter. Version 2.0.0 added `ProtocolVersionV2` (reviewed artifact
manifests and explicit `incomplete` closeouts), `GoalStore` / `CoordinationStore`
/ portable `TaskHandoff` verification, durable/SQL fence coordinators, and
canonical JSON receipt commitments under module path
`github.com/WillBeebe/nexum/v2`. Version 2.0.2 adds `nex.Accord` / `AccordStore`
evidence-gated collective decisions alongside cryptographic, fencing, and
durability hardening. Version 2.1.0 adds `AccordGate` conditional DAGs,
`BallotPrivacySealedPaillier` CDS94 sealed-ballot Accords, `OpenSQL*Store`
stateless SQL checkpoint failover, `adapter.AccordAuthority`, and native fuzz
coverage. Version 2.2.0 adds `GoalPlan.ReadyTasks` deterministic DAG task
scheduling alongside store, coordination, outbox, and Paillier hardening. Version
2.3.0 adds `GoalPlan.ReadyTasksWithGates`, `CoordinationStore.ReadyTasks`,
`nex.TryHash`, goroutine-safe `*nex.Contract`, `Outbox` 4 MiB sealed-Accord cap
alignment and metadata indexing (`OutboxStats`), reference-counted vault locks,
write-warmed store caches, and a 256-entry `GoalStore` cache. Version 2.3.1
hardens `Outbox` metadata-index pruning on non-decreasing file counts and moves
store cache warming onto lock-scoped post-commit hooks with SQL monotonic
version guards. Version 2.4.0 adds cached `Public.Validate`, `block_fast` dissent, upfront `PlannedDependencies`, `ExecutionAttestation`, Paillier fast paths, and batch handoff verification. Version 2.4.1 replaces duplicated FIFO store caches with generic generation-tagged `boundedCache[V]`, adds nil-safe `SetCacheLimits`/`SetGateCacheLimits`, and exposes `CacheEntries`/`CacheBytes`/`CacheEvictions` in `StoreStats`. Version 3.0.0 upgrades the module path to `github.com/WillBeebe/nexum/v3` (Go 1.26, 0 new external dependencies) and adds R1 Tier-2 Multi-Authority Consensus + $(t,n)$-Threshold Paillier DKG and R2 `ShardedGoalStore`, `StreamingWorkReport`, `ProtocolSpecV3`, `TwoPhaseSealedAccord`, and Blueprint §7.5 Hardened Causal Stage-Scoped SoD (see [v3 architecture](docs/NEXUM_V3_ARCHITECTURE.md)). Version 3.0.1 raises the Paillier and Threshold Paillier minimum modulus floor and defaults to 3072 bits (`384`-byte public modulus), switches `chargeledger.ChargeDigest` to SHA-256 (invalidating pre-`v3.0.1` `ScopeReceipt` digests), enforces fail-closed RFC 9180 HPKE in `internal/message`, and removes deprecated legacy batch/host, key-wrapping/trade stub, and v1 prototype code (persisted `< 3072`-bit sealed state and pre-`v3.0.1` receipts must be drained/re-issued; see breaking-change notes in [v3 architecture](docs/NEXUM_V3_ARCHITECTURE.md) and [CHANGELOG](CHANGELOG.md)). Version 3.0.2 supersedes `v3.0.1` (`d08f4bc`) with updated breaking-change migration docs and synchronized `SOURCE_MANIFEST.json` while keeping the `v3.0.1` Go implementation unchanged. See [durable agreements](docs/DURABLE_AGREEMENTS.md),
`go run ./examples/durable-retry`, `go run ./examples/reconcile-handoff`,
`go run ./examples/coordination`, `go run ./examples/accord`,
`go run ./examples/policy-graph`, and `go run ./examples/dag-orchestrator`.

# Collaboration examples — Nexum v3

Run from the repository root with Go 1.26 or newer:

```sh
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
go test -race ./examples/...
```

The first five examples use the released Nexum client and primitives. Bounty, compute lease
and delegation share the general contract constructor and atomic settlement.
Knowledge exchange uses encrypted envelopes; collective funding uses encrypted
aggregation and equality proofs. Their application logic does not need an
escrow-specific constructor.

These local examples need no model keys or hosted service. State is lost on
restart, keys remain in process, and external resource enforcement is the
application's responsibility. See the technical design and changelog.

## Restart, coordination, and accord integration

Run `go run ./examples/durable-retry` to exercise the Store API.
It reopens encrypted local state and retries the same signed operation without
adding receipts. `go run ./examples/return-handoff` builds and verifies a native
V3 `ProtocolV3EvidenceBundle` for a rejected attempt with preserved witness
dissent and successor digests. `go run ./examples/reconcile-handoff` loses a
transport response, drives native V3 `ProtocolCommandV3` submissions through
`adapter.Outbox` and `adapter.ProtocolAuthority`, records a failure honestly
(`adapter.WorkSucceeded == false`), and refuses the old owner after a
stopped-writer handoff. `go run ./examples/coordination` executes a multi-task
DAG on `ProtocolV3Store` and verifies portable `TaskHandoffV3` proofs.
`go run ./examples/accord` layers an evidence-gated native V3 `PublicAccordV3` /
`AccordV3Store` release decision over upstream handoffs, verifying weighted
voting, bounded veto, preserved dissent, offline `VerifyV3AccordBundle` replay,
and `AuthorizeProtocolV3FromAccord` downstream authorization.
`go run ./examples/policy-graph` combines five native V3 capabilities across two
stateless pods sharing encrypted SQL checkpoint stores (`OpenSQLGoalStore`,
`OpenSQLProtocolV3Store`, `OpenSQLCoordinationStore`, `OpenSQLAccordV3Store`),
executing a `TwoPhaseSealedAccord` (`BallotPrivacyTwoPhaseSealed`) with NXOR01
CDS94 `{0,1}` proofs and GMR homomorphic tally proofs committed through
`adapter.Outbox` + `adapter.AccordAuthority`, and unlocking a conditional
`AccordGate` DAG branch exclusively. `go run ./examples/dag-orchestrator` wraps
encrypted local `GoalStore`, `ProtocolV3Store`, `CoordinationStore`, and
`AccordV3Store` handles in a reusable `RunLedger` helper for a single-host
multi-agent DAG spanning generation-fenced leases, honest `rejected` and
`incomplete` closeouts, offline `VerifyTaskHandoffV3` + SHA-256 checks between
waves, and parallel reviewer `AccordGate` consensus branching via
`ReadyTasksWithGates`. Read
[durable agreements](../docs/DURABLE_AGREEMENTS.md) for application key
management and outbox requirements.

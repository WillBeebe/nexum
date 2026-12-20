# In-Process Multi-Agent DAG Orchestrator (Native V3)

Run `go run ./examples/dag-orchestrator` from the repository root (or verify with
`go test -race ./examples/dag-orchestrator`).

This example demonstrates a complete single-host, in-process multi-agent DAG
orchestrator built on native Nexum V3 using a reusable `RunLedger` helper
(`ledger.go`) over encrypted local stores (`GoalStore`, `ProtocolV3Store`,
`CoordinationStore`, and `AccordV3Store`).

## Architecture

```text
Wave 1 (parallel)                Wave 2 (synthesis)         Wave 3 (AccordGate)           Wave 4 (exclusive branch)
─────────────────                ──────────────────         ───────────────────           ─────────────────────────
design (gen1 stale -> gen2 ok) ─┐
build  (gen1 reject -> gen2 ok) ├─► release-packet ───────► release-gate (V3 Accord) ───► deploy-staged [unlocked]
compat (honest TaskRejected)   ─┤   (pins all 4 outcomes)   ├─ arch: approve direct /     deploy-direct [blocked]
canary-probe (TaskIncomplete)  ─┘   fast-ship-blocked       │        dissent staged       hold-release  [blocked]
                                    [refused: mismatch]     ├─ security: veto direct /
                                                            │            approve staged
                                                            └─ ops: approve staged
```

## `RunLedger` abstraction (`ledger.go`)

`RunLedger` wraps the four isolated AES-256-GCM encrypted stores and exposes a
minimal orchestration surface that applications can adapt directly:

- `OpenRunLedger` / `ReopenRunLedger`: opens four private `0700` encrypted store
  directories (`goals`, `protocols`, `coordination`, `accords`) with a 32-byte
  key and verifies persisted `GoalPlan` history on reopen.
- `TaskSpec` / `AppendRevision` / `VerifyPlan`: constructs immutable tasks and
  `AccordGate` declarations and appends signed `PlanRevision` entries.
- `ReadyTasksWithGates` / `StoreReadyTasks` / `DiscoverGoal`: schedules unblocked
  tasks across both task dependencies and `AccordGate` resolutions.
- `ClaimTask`: builds a native `ProtocolSpecV3` specification with an independent
  witness quorum and installs a generation-fenced `TaskLease`.
- `ExecuteAccepted`, `ExecuteRejected`, `ExecuteIncomplete`: drive native V3
  stage reports (`SignStageReport`), graded witness reviews (`SignGradedReview`),
  transcript recording (`RecordTranscript`), and authority-signed terminal
  bindings (`SignTaskTerminalBindingV3` / `Finalize`).
- `FinalizeAndExport` & `CompletedTask.VerifyOffline`: finalizes attempts,
  exports wire-portable JSON `TaskHandoffV3` proofs, replays them offline via
  `nex.VerifyTaskHandoffV3`, and verifies raw artifact bytes against committed
  SHA-256 digests (`nex.ArtifactRef.Verify`).
- `CreateAccord`, `AttestHandoff`, `CastBallot`, `CastVeto`, `ResolveAccord`,
  `RecordAccordGate`: manages evidence-gated `PublicAccordV3` reviewer consensus
  for concurrent reviewer goroutines, persists verified bundles to
  `AccordV3Store`, and offline-verifies `V3AccordExportBundle` via
  `nex.VerifyV3AccordBundle` before recording the `AccordGate`.

## Scenario walkthrough

1. **Wave 1 — parallel execution, stale-lease fencing, and honest non-accept closeouts**:
   - `design`: generation 1 completes its protocol without finalizing before
     lease expiry; generation 2 reclaims (`ExpectedGeneration: 1`) and finalizes
     `accepted`, while generation 1's late `Finalize` fails with
     `nex.ErrTaskStale`.
   - `build`: generation 1 fails independent graded witness review
     (`Approve: false`, `Severity: critical`, `QuorumRejected`), confirming an
     attempted `TaskAccepted` terminal binding fails closed with
     `nex.ErrTerminalBindingMismatch`. The authority finalizes honestly as
     `TaskRejected` with the `diagnostic` failure artifact preserved. Generation 2
     verifies generation 1's rejected handoff offline, reclaims
     (`ExpectedGeneration: 1`), fixes the defect, and finalizes `accepted`.
   - `compat`: detects a breaking schema field, receives blocking witness review,
     closes honestly as `TaskRejected` with its `diagnostic` failure artifact
     preserved, and stays rejected for downstream gating.
   - `canary-probe`: required witness is unavailable at the return deadline; the
     authority closes honestly as `TaskIncomplete`, preserving the partial
     `observation` artifact.
2. **Wave 2 — offline handoff verification and outcome-pinned synthesis**:
   - Every Wave-1 handoff is replayed offline via `nex.VerifyTaskHandoffV3` with
     SHA-256 content verification (`ArtifactRef.Verify`) before any bytes are
     passed downstream.
   - `release-packet` explicitly pins `design` (`accepted`), `build` (`accepted`),
     `compat` (`rejected` / `diagnostic`), and `canary-probe` (`incomplete` /
     `observation`) in both its `TaskSpec.Dependencies` and its reviewed
     `EvidenceManifest.Inputs`.
   - A negative-control task (`fast-ship-blocked`) requiring `compat=accepted`
     is omitted by `ReadyTasksWithGates` and refused by `Claim` with
     `nex.ErrTaskDependency`.
3. **Wave 3 — parallel reviewer `AccordGate` attestation and consensus**:
   - `PlanRevision` #3 adds `AccordGate` (`release-gate`) and three mutually
     exclusive Wave-4 branches (`deploy-direct`, `deploy-staged`,
     `hold-release`) pinned by both option ID and binding commitment.
   - Before gate resolution, `ReadyTasksWithGates` returns `[]` and claiming
     `deploy-staged` returns `nex.ErrTaskDependency`.
   - The coordinator attests wire-decoded `packet`, `compat`, and `probe`
     `TaskHandoffV3` proofs into `PublicAccordV3`. Three reviewer goroutines
     (`architecture`, `security`, `operations`) independently verify upstream
     handoffs offline and submit signed ballots and `security`'s bounded
     evidence-cited blocking veto.
   - `direct-release` fails both its evidence guard (`compat` rejected, `probe`
     incomplete) and `security`'s blocking veto. `staged-rollout` wins
     deterministically (`approve_weight: 5`, `dissent_weight: 2`, mandatory
     `security` role satisfied) while preserving `architecture`'s minority
     dissent digest.
4. **Wave 4 — gate-driven branching (`ReadyTasksWithGates`) and reopen verification**:
   - After persisting to `AccordV3Store`, decoding via
     `DecodeV3AccordExportBundleStrict`, offline `nex.VerifyV3AccordBundle`
     replay, and `CoordinationStore.RecordAccord`, `GoalPlan.ReadyTasksWithGates`
     returns exclusively `["deploy-staged"]` (and `CoordinationStore.ReadyTasks`
     includes `deploy-staged` while excluding both non-winning branches and the
     mismatched control task).
   - Direct `Claim` attempts on `deploy-direct` and `hold-release` fail with
     `nex.ErrTaskDependency`.
   - `deploy-staged` verifies `release-packet`'s handoff offline, runs its
     reviewed native V3 attempt, and finalizes `accepted`.
   - All four encrypted stores are reopened with the same key to verify
     `nex.VerifyGoalPlan`, persisted `GateStatus`, and `DiscoverGoal` states.

## Trust boundaries

- All identities, checkpoints, and artifacts run inside one local process with
  ephemeral keys and temporary directories discarded on exit.
- Encrypted local stores protect checkpoint confidentiality and integrity on one
  host, not distributed consensus across independent hosts.
- Callers supply the authoritative monotone height source, manage the 32-byte
  checkpoint encryption key in platform key storage, and enforce task lease
  generations atomically against any external side-effect target.

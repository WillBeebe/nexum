# In-Process Multi-Agent DAG Orchestrator

Run `go run ./examples/dag-orchestrator` from the repository root (or verify with
`go test -race ./examples/dag-orchestrator`).

This example demonstrates a complete single-host, in-process multi-agent DAG
orchestrator built on Nexum v2.3.1 using a reusable `RunLedger` helper
(`ledger.go`) over encrypted local stores (`GoalStore`, `ProtocolStore`,
`CoordinationStore`, and `AccordStore`).

## Architecture

```text
Wave 1 (parallel)                Wave 2 (synthesis)         Wave 3 (AccordGate)           Wave 4 (exclusive branch)
─────────────────                ──────────────────         ───────────────────           ─────────────────────────
design (gen1 stale -> gen2 ok) ─┐
build  (gen1 reject -> gen2 ok) ├─► release-packet ───────► release-gate (Accord) ──────► deploy-staged [unlocked]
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
- `ClaimTask`: builds a `ProtocolVersionV2` specification matching the task's
  `Outputs` (`SuccessArtifacts`) and `FailureOutputs` (`FailureArtifacts`) and
  installs a generation-fenced `TaskLease`.
- `ExecuteAccepted`, `ExecuteRejected`, `ExecuteIncomplete`: drive full
  `ProtocolV2` transitions (`admit`, `commit`, `report`, witness `review`,
  `resolve`, `return`, or deadline `incomplete` closeout).
- `FinalizeAndExport` & `CompletedTask.VerifyOffline`: finalizes attempts,
  exports wire-portable JSON `TaskHandoff` proofs, replays them offline via
  `nex.VerifyTaskHandoff`, and verifies raw artifact bytes against committed
  SHA-256 digests (`nex.ArtifactRef.Verify`).
- `CreateAccord`, `AttestHandoff`, `CastVote`, `CastVeto`, `ResolveAccord`,
  `RecordAccordGate`: manages evidence-gated reviewer consensus with serialized
  head commits for concurrent reviewer goroutines and offline
  `nex.VerifyAccordBundle` verification before recording the `AccordGate`.

## Scenario walkthrough

1. **Wave 1 — parallel execution, stale-lease fencing, and honest non-accept closeouts**:
   - `design`: generation 1 completes its protocol without finalizing before
     lease expiry; generation 2 reclaims (`ExpectedGeneration: 1`) and finalizes
     `accepted`, while generation 1's late `Finalize` fails with
     `nex.ErrTaskStale`.
   - `build`: generation 1 fails independent witness review (`Dissent: true`),
     confirming `"accept"` is blocked (`nex.ErrProtocolEvidence` under
     `DissentPolicy: "block"`). The owner resolves `"reject"` and returns the
     `diagnostic` failure artifact (`TaskRejected`). Generation 2 verifies
     generation 1's rejected handoff offline, reclaims (`ExpectedGeneration: 1`),
     fixes the defect, and finalizes `accepted`.
   - `compat`: detects a breaking schema field, receives witness dissent, closes
     honestly as `TaskRejected` with its `diagnostic` failure artifact preserved,
     and stays rejected for downstream gating.
   - `canary-probe`: required witness is unavailable at `ReturnByHeight`; the
     owner closes honestly as `TaskIncomplete`, preserving the partial
     `observation` artifact.
2. **Wave 2 — offline handoff verification and outcome-pinned synthesis**:
   - Every Wave-1 handoff is replayed offline via `nex.VerifyTaskHandoff` with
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
     handoffs into `AccordStore`. Three reviewer goroutines (`architecture`,
     `security`, `operations`) independently verify upstream handoffs offline
     and commit their signed votes and bounded evidence-cited blocking veto.
   - `direct-release` fails both its evidence guard (`compat` rejected, `probe`
     incomplete) and `security`'s blocking veto. `staged-rollout` wins
     deterministically (`approve_weight: 5`, `dissent_weight: 2`, mandatory
     `security` role satisfied) while preserving `architecture`'s minority
     dissent digest.
4. **Wave 4 — gate-driven branching (`ReadyTasksWithGates`) and reopen verification**:
   - After offline `nex.VerifyAccordBundle` replay and
     `CoordinationStore.RecordAccord`, `GoalPlan.ReadyTasksWithGates` returns
     exclusively `["deploy-staged"]` (and `CoordinationStore.ReadyTasks` includes
     `deploy-staged` while excluding both non-winning branches and the
     mismatched control task).
   - Direct `Claim` attempts on `deploy-direct` and `hold-release` fail with
     `nex.ErrTaskDependency`.
   - `deploy-staged` verifies `release-packet`'s handoff offline, runs its
     reviewed `ProtocolV2` attempt, and finalizes `accepted`.
   - All four encrypted stores are reopened with the same key to verify
     `nex.VerifyGoalPlan`, persisted `GateStatus`, and `DiscoverGoal` states.

## Sample output

```json
{
  "example": "dag-orchestrator",
  "wave1_ready": [
    "design",
    "build",
    "compat",
    "canary-probe"
  ],
  "wave1_outcomes": {
    "build": "accepted",
    "canary-probe": "incomplete",
    "compat": "rejected",
    "design": "accepted"
  },
  "build_gen1_outcome": "rejected",
  "build_gen1_accept_blocked": true,
  "build_gen2_generation": 2,
  "stale_lease_finalize_rejected": true,
  "wave2_ready": [
    "release-packet"
  ],
  "blocked_control_claim_refused": true,
  "wave2_outcome": "accepted",
  "offline_handoffs_verified": 7,
  "wave4_ready_before_gate": [],
  "pre_gate_branch_claim_refused": true,
  "accord_phase": "decided",
  "accord_winning_option": "staged-rollout",
  "accord_participating_count": 3,
  "accord_participating_weight": 7,
  "accord_dissents_preserved": 1,
  "wave4_ready_after_gate": [
    "deploy-staged"
  ],
  "store_ready_includes_winner": true,
  "store_ready_excludes_losers": true,
  "final_executed_branch": "deploy-staged",
  "final_branch_outcome": "accepted",
  "reopen_plan_and_gate_verified": true
}
```

## Trust boundaries

- All identities, checkpoints, and artifacts run inside one local process with
  ephemeral keys and temporary directories discarded on exit.
- Encrypted local stores protect checkpoint confidentiality and integrity on one
  host, not distributed consensus across independent hosts.
- Callers supply the authoritative monotone height source, manage the 32-byte
  checkpoint encryption key in platform key storage, and enforce task lease
  generations atomically against any external side-effect target.

# Two-Phase Sealed Conditional Policy Graph (Native V3)

Run `go run ./examples/policy-graph` from the repository root (or verify with
`go test -race ./examples/policy-graph`).

This example showcases five native Nexum V3 pillars working together in a
single zero-external-dependency scenario:

1. **Shared encrypted SQL checkpoint stores** (`OpenSQLGoalStore`,
   `OpenSQLProtocolV3Store`, `OpenSQLCoordinationStore`, `OpenSQLAccordV3Store`):
   A self-contained stdlib `database/sql/driver` (`mempg.go`) simulates a shared
   PostgreSQL instance with `pg_advisory_xact_lock` and atomic transactions
   across four isolated AES-256-GCM namespaces (`policy-graph-goals`,
   `policy-graph-protocols`, `policy-graph-coordination`,
   `policy-graph-accords`).
2. **Upstream native V3 tasks and portable `TaskHandoffV3` proofs**:
   Pod A runs three upstream `ProtocolSpecV3` tasks (`patch` accepted, `window`
   accepted, `safety` honestly closed as `incomplete` when the required witness
   is unavailable at the return deadline) and exports wire-portable
   `TaskHandoffV3` proofs.
3. **Two-phase sealed Paillier Accord + `AccordGate` conditional DAG**:
   Pod A runs a `TwoPhaseSealedAccord` (`BallotPrivacyTwoPhaseSealed`)
   single-choice Accord with a mandatory `safety` role and three competing
   options (`full-rollout`, `canary-rollout`, `hold-and-remediate`), attests the
   three `TaskHandoffV3` proofs (`AttestEvidenceV3`), freezes options via
   `FreezeProposals`, encrypts all four voters' ballots with 3072-bit Paillier
   and binary NXOR01 CDS94 `{0,1}` proofs (`EncryptTwoPhaseSealedBallot`), and
   computes homomorphic GMR-backed aggregate tally proofs (`Tally`) without
   decrypting any individual ballot. A signed `PlanRevision` declares
   `AccordGate` (`release-gate`) gating three mutually exclusive downstream
   tasks (`full-rollout-task`, `canary-rollout-task`, `hold-remediation-task`)
   pinned by both option ID and binding commitment.
4. **Durable outbox commit via `adapter.Outbox` + `adapter.AccordAuthority` (`KindAccord`)**:
   The verified `V3AccordExportBundle` is wrapped in `adapter.AccordCommandV3`,
   enqueued in `adapter.Outbox`, and reconciled through `adapter.AccordAuthority`
   into Pod A's SQL-backed `AccordV3Store`. The first delivery simulates a
   dropped transport response (`DropNext: true`, `ErrLostResponse`) after the
   SQL write succeeds; an exact signed retry (`Outbox.Reconcile` +
   `RecordVerified`) recovers cleanly with idempotent verification.
5. **Stateless Pod B failover, offline verification, and exclusive branch unlocking**:
   Pod A closes its database pool and Pod B opens fresh `OpenSQL*Store` handles
   against the same shared SQL database with zero directory copy. Pod B exports
   the canonical signed V3 bundle from SQL (`ExportSignedBytes`), strictly
   decodes (`DecodeV3AccordExportBundleStrict`), verifies offline with zero
   private keys (`nex.VerifyV3AccordBundle`), records the resolution on
   `release-gate` (`CoordinationStore.RecordAccord`), and runs `DiscoverGoal`:
   - Only `canary-rollout-task` unlocks (`DependenciesReady: true`,
     `GatesReady: true`).
   - `full-rollout-task` and `hold-remediation-task` remain blocked with
     `GatesMismatch: true`, and `Claim` refuses both with `ErrTaskDependency`.
   - Pod B claims, executes (`active` -> `complete`), and finalizes
     `canary-rollout-task` (`accepted`).

## Trust boundaries

- The demo uses an in-process SQL driver, ephemeral Ed25519 and 3072-bit
  Paillier keys, and a temporary outbox directory discarded on exit. Production
  deployments must connect `OpenSQL*Store` to a durable PostgreSQL or SQLite
  database, protect the 32-byte AES-GCM checkpoint key and `SealedTallyKey` in
  platform key management, and supply an authoritative monotone host height.

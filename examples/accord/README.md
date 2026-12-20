# Evidence-gated release governance Accord (Native V3)

Run `go run ./examples/accord` from the repository root (or verify with
`go test -race ./examples/accord`).

This example upgrades `examples/coordination` from post-hoc imperative Go glue
to a kernel-enforced collective decision using native V3 `nex.PublicAccordV3`
and `nex.AccordV3Store`.

## Scenario walkthrough

1. **Upstream coordination (`GoalStore`, `ProtocolV3Store`, `CoordinationStore`)**:
   Three independent native V3 (`ProtocolSpecV3`) tasks execute concurrently
   under a signed `GoalSpec` and export portable JSON `TaskHandoffV3` proofs:
   - `patch` (`config` artifact): independently reviewed and `accepted`.
   - `window` (`window` artifact): independently reviewed and `accepted`.
   - `safety` (`observation` artifact): required witness is unavailable at
     the return deadline, so the coordinator closes the attempt honestly as
     `incomplete` while preserving the partial observation artifact.
2. **Multi-role `PublicAccordV3Spec` with verified V3 handoff predicates**:
   Five authenticated `nex.Public` participants deliberate over three competing
   options bound to concrete downstream V3 commitments:
   - `planner`: independent attester and deterministic resolver
     (`RequireIndependentResolver: true`; cannot vote, veto, or propose).
   - `release` (role `release`, weight 2), `sre` (role `sre`, weight 2),
     `safety` (role `safety`, weight 3, bounded `veto`), and `security`
     (role `security`, weight 2, bounded `veto`).
   - Competing options:
     - `full-rollout` (`BindingProtocolSpecV3` -> full rollout `ProtocolSpecV3`):
       requires `accepted` `patch` and `window` artifacts, `accepted` `safety`,
       `GuardNoWitnessDissent` on `safety`, and mandatory `security` approval.
     - `canary-rollout` (`BindingProtocolSpecV3` -> 5% canary `ProtocolSpecV3`):
       requires `accepted` `patch` and `window` artifacts, verified `observation`
       slot on `safety` (`accepted` or `incomplete`), and mandatory `sre` approval
       (plus global mandatory `safety` approval).
     - `hold-and-remediate` (`BindingDisposition` -> `"hold"`): eligible whenever
       `safety` is `incomplete`, `rejected`, or has witness dissent.
3. **Automatic evidence disqualification, bounded veto, and preserved dissent**:
   - The kernel replays all three wire-decoded `TaskHandoffV3` proofs inside
     `PublicAccordV3.AttestEvidence`, deriving `VerifiedEvidenceFact` records
     with `Assurance: "verified"`.
   - `full-rollout` fails its guard automatically on the incomplete `safety`
     handoff (`outcome_mismatch` and `protocol_not_complete` —
     `GuardNoWitnessDissent` fails closed on incomplete/unwitnessed handoffs
     even though `HasWitnessDissent` is `false`).
   - `release` casts a signed `PublicAccordV3Ballot` approving `full-rollout`
     and dissenting on `canary-rollout` with a pinned `RationaleHash`.
   - `safety` dissents on `full-rollout`, approves `canary-rollout`, and casts a
     bounded evidence-cited blocking veto (`SignPublicAccordV3Veto` /
     `CastVeto`) on `full-rollout` citing `["safety"]`. A second veto attempt by
     `safety` is rejected with `nex.ErrPublicAccordV3Veto`
     (`MaxVetoesPerActor: 1`).
   - `safety`, `sre`, and `security` approve `canary-rollout` (3 approvers,
     weight 7 vs dissent weight 2, margin 5 >= 3, mandatory `safety` and `sre`
     roles satisfied).
4. **Durable encrypted `AccordV3Store`, reopen, and idempotent exact retry**:
   - `AccordV3Store` checkpoints the verified `V3AccordExportBundle` with
     AES-256-GCM and OS `flock`.
   - The store is reopened with the same key and exact retries of
     `PutVerified` return the identical terminal head without creating conflicts.
5. **Offline verification and enforceable downstream binding**:
   - `ExportSignedBytes` emits canonical V3 JSON decoded via
     `DecodeV3AccordExportBundleStrict` and replayed offline via
     `nex.VerifyV3AccordBundle` with zero private keys and zero source stores.
   - Raw upstream artifact bytes are verified offline against the kernel-derived
     `VerifiedEvidenceFact.ArtifactRefs`.
   - `nex.AuthorizeProtocolV3FromAccord` rejects the disqualified `full-rollout`
     spec (`ErrAccordBinding`), `nex.AuthorizeDispositionFromV3Accord` rejects
     the non-winning `"hold"` disposition (`ErrAccordBinding`), and
     `nex.AuthorizeProtocolV3FromAccord` authorizes the winning `canary-rollout`
     `ProtocolSpecV3`, which is then created and activated (`active` phase) in a
     downstream `ProtocolV3Store` matching `WinningCommitment`.

## Verification and trust boundaries

- The demo uses temporary directories, in-process Ed25519 keys, and a random
  32-byte storage key discarded on exit; production applications must keep
  storage keys in a protected platform key store and retain signed commands in a
  durable outbox before submission.
- `VerifyV3AccordBundle` proves signature validity, pinned upstream V3 evidence
  replay, deterministic guard and tally evaluation, preserved dissent, and
  downstream commitment authorization offline. Host clock monotonicity, external
  deployment side effects, and authenticating the expected `(accordID, head)`
  pins remain explicit application trust boundaries.

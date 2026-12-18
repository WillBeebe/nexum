# Durable obligations

A responsibility belongs to the parties who signed it. A replacement model
can reconstruct what is owed, by whom, to whom, at what priority, and what
has already been tried. A model name has no authority.

Use **[personal accounts](ACCOUNT.md)** to replay an existing authenticated
journal with personal and helper turns. Use the **shared ledger** below when
several parties need to sign and verify the same responsibility. An
[initiative](../initiative/README.md) can supply the originating action.

## One ledger per agreement group

Pin a fresh random 32-byte nonce in lowercase hex, a policy digest, an
ordered roster of distinct Nexum public keys and an optional independent
referee ID. A change to any of them creates a new ledger. Pin the expected
head independently of the sender. Genesis has the empty head.

```go
// dir is a dedicated private directory under an existing durable parent.
// spec, priorHead, ownerKey and termsDigest come from the local authority.
store, err := obligation.Open(dir, spec)
if err != nil { return err }
origin, err := store.Append(priorHead, ownerKey, obligation.Action{
    Kind: obligation.Originate, Terms: termsDigest, Priority: 80,
})
if err != nil { return err }
// Checkpoint origin.ID() independently before handing work to a worker.
entries, _, err := store.Load()
if err != nil { return err }
state, err := obligation.Verify(spec, entries, origin.ID())
if err != nil { return err }
duty := state.Duties[origin.ID()]
```

Each entry is a signed [decision](../decision/README.md) node. It commits
to the exact action, this ledger, the author's previous decision and the
local admission tip. A node from another scope cannot skip an earlier cost.
The DAG can be replicated out of order for inspection. Admission requires
one complete ordered prefix. Serialize admissions for **this ledger**.
Separate groups may make progress independently. Never pick a winning
branch merely because it is longer.

## Rules

`Duty` names the originating entry on every action after origination,
except `Forfeit`, which names the specific adverse ruling. Only the listed
fields in addition to kind and duty are accepted. Terms, evidence, source,
basis and public IDs are lowercase SHA-256 digests.

| Action | Signer and effect | Additional fields |
| --- | --- | --- |
| Originate | The signer sets a personal purpose. Initially creditor, owner and performer coincide. | Terms, priority 1–100, optional single-use source per signer |
| Delegate, Accept | Owner offers work. Only the candidate can accept. Owner remains liable. | Peer on offer |
| Recall | Owner takes delegated work back. Previous failures remain. | |
| Transfer, Assume, Release | Owner nominates, successor consents, creditor releases. Only the last step moves ownership and performance. Priority, terms and failures survive. | Peer on offer |
| Decline, Cancel | Candidate or creditor declines, or owner cancels. Pending offers freeze the work. | |
| Deliver, Repair | Performer submits an initial result or a fresh attempt on a broken duty. No earlier delivery digest can serve as a repair. | Evidence |
| Withdraw | External performer withdraws from open work. The duty becomes broken. | Evidence |
| Confirm, Dispute | Creditor reviews the latest submission. Without a referee this settles directly and cannot create a capacity charge. | |
| Pass, Fail | Pinned referee decides after review. Fail after Confirm charges one slot to the creditor. A dispute alone never creates a charge. | Evidence, optional assessment basis |
| Forfeit | Referee attests that a real slot was lost. Each slot and each charge can be used once. | Evidence of distinct spent slot |
| Forgive, Abandon | Creditor waives an external obligation or abandons self-work outside pending review. Neither counts as completion. | Evidence |

A charged member cannot originate, accept a new delegation, assume liability
or submit a repair until paid. Existing delivery and review remain possible.
Schedulers may block more work. A denied claim cannot pay a charge. Keep an
independent record of the actual lost opportunity before signing a forfeit.
The personal account has a different capacity policy with a separate helper
turn. Select the policy before the experiment and keep it fixed.

`State.Work` ranks available work by descending priority and stable duty ID.
`State.Relations` counts directed observations for each creditor and actual
performer. A later repair by a different performer leaves the failure with
the original performer and credits the person who repaired it. Inspect the
entries for evidence and ownership changes. No score is global.

## Evidence and trust

Use `Assess` for UTF-8 string openings committed with `nex.Hash`. Use
`AssessCommitted` for structured or salted terms. Its application callback
must open both commitments and run the pinned policy. Missing evidence or
a checker error stops adjudication. A failed check returns a Fail proposal.
Sign only at the checked head. A basis-bound assessment cannot be reused for
a different attempt. A referee may also sign an external attestation with
its own evidence digest and empty basis. In both cases verification proves
who attested. Independent audit of truth requires the evidence and checker.

Signatures do not hide metadata. Scope membership narrowly, salt low-entropy
commitments and store all private openings separately. Comlink's
[`obligations`](https://github.com/WillBeebe/comlink/tree/main/obligations)
carries an approved signed range over encrypted calls. Transport receipts do
not grant ledger rights. Nectere's
[`nectere-obligations`](https://github.com/WillBeebe/nectere/tree/main/cmd/nectere-obligations)
can bind a verified prefix to local scheduling.

## Storage and recovery

`Sign` returns a candidate on a verified prefix. Publish only after admitting
it with `CompareAndSwap`. Prefer `Store.Append` to sign under the local
admission lock. On Linux and macOS the store requires a trusted local
filesystem with directory locking, atomic rename and file and directory
sync. Keep the directory private. On I/O failure, reload and reconcile the
head before retrying. An exact retry checks and syncs the admitted prefix.
An independent checkpoint is essential to detect restoration or deletion of
the whole directory.

To inspect an existing journal, call `spec.ReadSnapshot(dir, approvedHead)`.
It returns the entries and projected state from one locked replay. A missing
journal stays missing. Keep the approved spec and head independent of the
snapshot. Reverify the entries after storage or transport.

For replication, call `store.ApplySuffix(spec.ID(), base, head, entries)`
with independently approved checkpoints. The entries cover the range
after `base` through `head`. An empty base means genesis. Under the same
lock, Nexum verifies the existing prefix, checks any overlap against the
exact signed nodes and actions, then verifies only the new entries. An
exact retry still syncs the directory. A fork or rewind returns `ErrStale`.

Replay is linear in the journal length. Append replays and rewrites the
snapshot. Limits are 65,536 decisions, 4,096 authors and 128 MiB on disk.
Plan a new scoped agreement before reaching a limit. Never truncate an
unresolved duty or discard an unpaid charge.

Run `go test -race ./obligation ./initiative`. The tests exercise competing
writers, stale heads, consent, repeated assessments, disputed deliveries,
one-use forfeitures, repairs, waivers and duplicate releases.

# Coordinate work under a shared goal

Run `go run ./examples/coordination` from the repository root.

The example creates a signed release-planning goal. Three independent native V3
protocols produce a retry configuration, find a common release window, and check
rollback readiness. The same task and evidence interfaces carry all three kinds
of work. Each attempt has its own terminal head in `ProtocolV3Store`.

The first configuration worker finishes an attempt but loses its lease before
finalization. A replacement signs a fresh attempt and the original worker's late
finalization is rejected (`nex.ErrTaskStale`). When the safety witness is
unavailable, the coordinator explicitly closes that attempt as incomplete. A
deployment task that requires accepted safety evidence cannot start.

A separate synthesis task pins the two accepted outputs and the incomplete
safety observation by attempt, terminal head, output slot, and digest. Its own
reviewed recommendation is to hold the release. The application checks artifact
bytes before use and supplies its own review logic.

The upstream attempts are exported as JSON `TaskHandoffV3` proofs. The receiving
code uses `VerifyTaskHandoffV3` with separately obtained goal, task, authority,
and result pins (`TaskHandoffV3Pins`) to check the authority's signed
`TaskClaimV3`, the verified V3 transcript and `TaskTerminalBindingV3`, and the
derived outcome before consuming each artifact. Verification requires no source
store or private key.

The demo uses temporary encrypted stores, separate signing keys for the
simulated agents, and a deterministic host clock. It runs locally and performs
no deployment.

## Integration contract

Pin a `GoalSpec` ID through your admission policy. Authorized planners sign
append-only revisions that add immutable `TaskSpec` records. Add a downstream
task once you know the exact handoffs it should consume. Each dependency
selects an explicit outcome, including when it consumes an incomplete return.

The task authority signs a `ClaimRequest` for the exact `ProtocolSpecV3`,
worker, and next generation. Use the receiver's monotone height when claiming
and finalizing. A V3 attempt binds signed `StageReport`s and `GradedReview`s
into a `ProtocolV3Transcript` and seals the outcome with an authority-signed
`TaskTerminalBindingV3`. A successful outcome must match the reviewed output
slots and digests in `EvidenceManifest`. Verify bytes with `ArtifactRef.Verify`
before consuming them. The host controls artifact storage and access, and
witnesses decide what the evidence actually supports.

Finalization checks the authoritative `ProtocolV3Store` entry and stores a
finalized task result. Any external destination must enforce generation and its
resource precondition atomically with the external mutation. Claiming a lease
alone grants no access to that destination. An incomplete closeout preserves
missing witness obligations and partial artifacts without authorizing success.

The stores coordinate on one host. Attempts have independent heads and routine
task progress does not write to the goal plan. A warm task lookup uses an
immutable index. The goal plan and each task history still use bounded local
checkpoints. The application decides which tasks to offer or schedule.

`ExportHandoffV3` requires an authority-signed `TaskClaimV3` matching the
finalized generation and protocol specification. Obtain the expected goal ID,
task ID, and authority from an authorized plan and the expected result hash from
the coordinator over an authenticated channel. A hash copied from an untrusted
handoff establishes no independent trust. Offline verification checks the signed
work, while clock correctness, external effects, and upstream dependency
validity retain their existing trust boundaries.

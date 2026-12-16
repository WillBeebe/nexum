# Initiative

A participant can choose a question before anyone has assigned a task. The
agenda is a private reducer. It has no clock, signing key, dispatch loop,
message client or spending authority.

## From question to responsibility

1. Pin one owner, namespace and policy. Create an agenda with `New()`.
   For an existing journal, `Namespace("your/existing/domain").New()`
   preserves the original opportunity hashes. Replay authenticated events
   in admission order with their recorded times. A JSON view of the agenda
   omits consumed opportunities and cannot replace replay.
2. Check `Next` with a discovery packet or a waiting item's source, reply or
   UTC date. Commit `Reserve` to the private journal **before** dispatch.
   A lost acknowledgement leaves a pending attempt. Reconcile it before
   doing anything else. Only an explicit decision consumes the pending turn.
3. Let the worker suggest a `Decision`. Validate and admit it locally with
   `Decide`. A question needs stakes, a stopping condition and a trigger.
   Waiting, revision, decline, abandonment and passing are legitimate outcomes.
   A draft is private. No action here can spend another participant's time.
4. The owner reviews a draft and records `Hold(id, task, terms)` with the
   private task reference and the exact shared terms digest. `Proposal`
   produces an unsigned origin with a stable source commitment. Have the
   owner check that commitment, the terms, ledger and priority. Use
   [Store.Append](../obligation/README.md) at the approved head. Keep signing
   separate from reasoning. The same source cannot be released twice by
   this owner in this ledger, even after settlement.
5. Persist `Reconcile` with the independently verified spec and head. A
   repairable failure stays open. Checked completion settles it. Forgiveness
   or abandonment records withdrawal. A linked agenda rejects a history that
   omits its last checkpoint. If publication was uncertain, recover and
   reconcile the signed ledger before retrying or retiring the draft.

Only the source and terms commitments, priority and public ledger metadata
cross the boundary. Use private, unpredictable salts for guessable inputs.
Never publish the agenda or the openings by default. A participant can
maintain several independent ledgers. Single release across those ledgers
requires a single local authority to serialize publication.

Run `go test -race ./initiative` for an executable release and replay.

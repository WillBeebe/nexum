# Consequences

A signed choice becomes part of the next decision only after a separate observer signs a result. An application supplies a deterministic reducer that computes the next state from the last state, the authorized action and the observed evidence. A reader can reconstruct the state after losing the entire process.

Each complete step contributes two nodes to a [decision graph](../decision). The actor extends its own chain and cites the last outcome. The observer extends its own chain and cites the new action. An empty head pins genesis. After a step, the trusted head is `step.Outcome.ID()`.

## Pin the rules and the starting point

Create a `consequence.Spec` with two independently pinned Nexum public identities using different signing keys. Set `Policy` to a digest committing to application rules, reducer version, encoding and experiment ID. Use a fresh ID per independent run. Set `Initial` to `nex.Hash(initial)`, where `initial` is the exact nonempty byte slice that starts the simulation.

Retain the trusted spec or its `ID()` separately from untrusted data. The implementation cannot select the correct reducer from its digest. The application must select it under the pinned policy. An application that accepts only precommitted scenarios can include their commitment in the policy and check the opening in its reducer.

## Advance one step

A simulation host that controls both signing identities can use the following sequence under an exclusive write lock. Use a dedicated 32-byte key from a cryptographic random source, stored outside the journal.

```go
step, next, err := consequence.Append(
    spec, steps, head, initial, key,
    actor, observer, action, evidence, reduce,
)
if err != nil {
    return err
}
// Implement commit with durable compare-and-swap against the old head.
// Keep any stored plaintext state confidential or recover it by replay.
if err := commit(head, step, step.Outcome.ID()); err != nil {
    return err
}
use(next)
```

Independent signers can share the journal key without sharing either signing key.

1. The actor calls `Authorize(spec, steps, head, initial, key, actor, action, reduce)` and retains the exact signed intent while awaiting the result.
2. The observer calls `OpenIntent(spec, steps, head, initial, key, intent, reduce)` to inspect the authorized action. Authenticate the intent ID against the request being answered when multiple requests are possible.
3. After obtaining evidence, the observer calls `Observe(spec, steps, head, initial, key, observer, intent, evidence, reduce)` and returns the complete step. Check that the returned action ID matches the outstanding intent.
4. Confirm the new history with `Replay` before accepting the state from a peer. Persist the step atomically and retain its head independently to detect a restored older snapshot.

Every operation that derives state replays the preceding history. The reducer must be pure and validate every state, action and evidence payload. A reducer may refuse an action or reject questionable evidence by returning an error. No result is published by this library.

## Reject a needless loss

A reducer can call `CheckTradeoff(chosen, costs)` before accepting an allocation. Compute the feasible options and each option’s costs from the pinned rules and authenticated inputs. The caller supplies one row per option and one nonnegative integer per consequence, with smaller values preferred. For example, give each affected group a column for unserved requests and another for permanent losses. Include all relevant duties and the chosen time horizon. Keep a right to decline separate from the allocation options.

If another option improves at least one column and worsens none, the function returns the first such index and `ErrDominated`. Return the error from the reducer to leave the old head in place. A real conflict between duties passes through for deliberation. This check cannot decide which duty matters more, detect an omitted cost, or prove why an agent chose a particular option. Pin the guard and its cost model as part of the policy.

## Release one outcome

`Disclose(spec, steps, head, initial, key, reduce)` replays the pinned history, then returns the complete final state and its salt. Keep private notes out of the reducer output if you intend to publish that state. Earlier openings, evidence, action bodies and the journal key stay private unless explicitly copied into the state. A recipient calls `VerifyDisclosure(spec, steps, head, disclosure)` with independently trusted pins. This proves that the disclosed bytes match the observer's signed commitment. Checking the hidden inputs still requires private replay. An empty history has no signed outcome to disclose.

## Verification boundaries

* `Verify(spec, steps, head)` checks public identities, signatures, sealed payload commitments, exact links, ordering and the final pin. It releases no plaintext. The graph exposes signer IDs, policy and initial commitments, lengths, ordering and the number of steps.
* `Replay(spec, steps, head, initial, key, reduce)` checks all public proofs first, then decrypts and recomputes every step. A wrong result under the pinned rules fails even with two genuine signatures. An empty history has no ciphertext to authenticate the key against.
* Actions and evidence have separate AES-256-GCM boxes with random nonces. Each signed scope binds its ledger, position and prior state. The outcome also binds the exact action and a fresh salted commitment to the resulting state. The evidence box holds the salt. An initial state with few possible values may be guessable from its digest. Include a secret random salt in the initial encoding if that matters.
* A valid observation proves what the observer attested. Its truth depends on the evidence source. A simulation controlling both identities has no independent external witness. The reducer may require additional signed observations.
* A fork, duplicate step or incomplete pair cannot replay within one selected history. Two writers can still produce separate valid histories from an older head. Use an authoritative writer or agreement protocol. Store any stable application event IDs in state and reject their reuse in the reducer. Signing the same action bytes again creates a distinct authorization. External execution and exactly-once delivery are outside this package.

The current full-history replay limit is 4,096 steps and 64 MiB of combined boxes. Each action, evidence item, initial state and reducer result is a nonempty byte slice up to 1 MiB. Enforce transport limits before decoding. A key should be used for a single ledger.

Run `go test -race ./consequence ./decision` to exercise separate signers, restart, graph interoperability, stale approvals, substituted ciphertext, conflicting branches and false transitions.

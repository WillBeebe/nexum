# Delegation

An editor can ask another editor to check a page. Sending the request leaves the first editor responsible. If the second declines, the first still owes a check. When either returns the work, the receipt binds who completed it to a digest of the evidence.

Import `github.com/WillBeebe/nexum/v3/delegation`. Each assignment uses two [Nexum identities](../nex) and a separate [decision ledger](../decision). Both parties can verify the full history offline with public keys. Neither has to share a private key.

## Choose a transition

| Current state | Signer | Action | Evidence | Result |
|---|---|---|---|---|
| Assigned | Principal | `Direct` | Required | Principal completed the work |
| Assigned | Principal | `Ask` | Empty | Request pending, principal responsible |
| Pending | Delegate | `Deliver` | Required | Delegate accepted and completed the work |
| Pending | Delegate | `Decline` | Empty | Invitation declined, principal responsible |
| Pending or declined | Principal | `Fulfill` | Required | Principal completed the work |

Completion ends the assignment. A delegate can refuse without taking on debt. Silence leaves the request open. There is no timeout, automatic reassignment, acceptance without delivery or further delegation.

## Use a receipt

1. Commit to the task's scope, obligations and criteria for completion. Use `delegation.New(principalPublic, delegatePublic, taskDigest)` to generate a fresh nonce once. For repeatable assignment IDs, supply a unique `Spec.Nonce` yourself. Task, nonce and evidence are lowercase SHA-256 hex strings. Keep the spec ID and expected head independently of any incoming messages.
2. Sign the desired step against the locally verified prefix. The initial prefix is `nil` with head `""`. Before sending, persist the step and head together, checking that the previous head is still current. A signer on another machine can submit the proposed step to the authoritative writer for this check.
3. Transport the JSON-encoded `Step` over an authenticated channel. Limit input size, reject unknown fields and trailing values, and handle only verified typed data. Each receipt exposes its action, links, author and digests. Keep sensitive details private and salt predictable commitments.
4. Apply `Receive` against the local durable prefix. An exact duplicate returns the current state, even after later steps. A changed head means one new step needs admission. Verify the actual evidence according to the pinned criteria before accepting a completion. Serialize admissions and persist the new head and receipt atomically.
5. After a restart, use `Verify(spec, steps, pinnedHead)`. Store only the ordered accepted steps, at most three per assignment. A nonempty `Last` distinguishes a signed decision from the initial role assignment. While open, `Liable` holds the principal's public ID. Once closed, `CompletedBy` and `Evidence` identify the signer and committed outcome.

For example, the principal can produce an invitation once the two public identities and scope are pinned.

```go
ask, err := delegation.Sign(spec, nil, "", principal, delegation.Ask, "")
if err != nil {
    return err
}
```

After receiving and verifying the invitation, the delegate can bind a result to that exact request.

```go
history := []delegation.Step{ask}
receipt, err := delegation.Sign(spec, history, ask.ID(), delegate,
    delegation.Deliver, nex.Hash(resultBytes))
if err != nil {
    return err
}
```

The principal can verify the response without the delegate's signing key.

```go
state, err := delegation.Receive(spec, history, pinnedAskID, receipt)
if err != nil {
    return err
}
if state.Closed() && state.Evidence == nex.Hash(resultBytes) {
    // Check the actual result against the task criteria before committing.
}
```

## What can be verified

Every step signs an exact record under the assignment ledger. The delegate cites the request. A principal who fulfills after a refusal cites both the request and the refusal. A replica can merge these nodes in any order through `decision.Graph`. Use `delegation.Verify` to enforce the role, evidence and transition rules on the ordered history.

A signature authenticates the claim. The application decides whether the work satisfies the obligation, whether to allow any external action and which writer admits competing updates. Two disconnected parties can produce valid competing completions from the same request. Keep a single authoritative tip or run an agreement protocol before acting. A receiver cannot detect a hidden fork or a restored older checkpoint from one history alone.

Run `go test -race ./delegation` to exercise restart, refusal, conflicting completions, duplicate delivery and altered evidence.

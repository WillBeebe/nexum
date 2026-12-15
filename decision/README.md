# Decision ledger

A review can cite decisions made in several smaller workflows. Each reviewer can check those dependencies on a local replica. Authors sign their own choices. A later correction adds a new node and leaves the original evidence intact.

The package is `github.com/WillBeebe/nexum/v3/decision`. Run `go test -race ./decision` to exercise a 24-way review, interrupted sync, conflicting successors, altered evidence and offline replay.

## Record a decision

1. Pin a ledger identifier and approved Nexum public keys independently of the peer sending records. Use a unique ledger identifier for each authority and disclosure boundary. For example, hash a versioned agreement and a fresh nonce with `nex.Hash`.
2. Commit to the scope using a hash of the workflow path. Commit to the decision using a hash of a versioned body containing a fresh private salt, the decision, and the evidence it considers. Keep the body and salt with the author. A peer can later verify an approved disclosure against `Content`.
3. Have the author check the body, relevant dependencies and latest durable head before calling `Sign`. Serialize signing and persist the accepted node and head together before sharing. Signing twice against one head can produce two competing histories.

```go
func record(g *decision.Graph, key nex.Identity, ledger, scope, content string, parents []string) (decision.Node, error) {
    p, err := key.Public()
    if err != nil {
        return decision.Node{}, err
    }
    n, err := decision.Sign(key, decision.Record{
        Ledger: ledger, Author: p.ID(), Scope: scope, Content: content,
        Previous: g.Head(p.ID()), Parents: parents,
    })
    if err != nil {
        return decision.Node{}, err
    }
    if err := g.Merge([]decision.Node{n}); err != nil {
        return decision.Node{}, err
    }
    return n, nil
}
```

Each record stores four lowercase SHA-256 digests, an optional predecessor and up to 256 additional dependency IDs. `Previous` links the author's history across every scope in the ledger. It is empty only for their first decision. To combine nested DAGs, cite their terminal node IDs in `Parents`. Omit any ID already cited in `Previous`. The signer sorts a copy of the parents and rejects repeated references. A citation records a dependency. Application policy decides whether it represents agreement, a dispute or something else.

Use `node.Verify(pinnedAuthor)` to check an individual signature and canonical record in isolation. It cannot establish ancestry or membership in the intended ledger.

Nexum signs the record under the `decision/v1` domain. The node ID is `nex.Hash(node)`, including the signature. Serialize the typed nodes using Go JSON. When decoding untrusted input, cap the wire size, reject unknown fields and trailing values, and process only the verified typed data.

## Synchronize two replicas

Use `decision.New(ledger, pins)` on each side. A receiver can send the values of its `Heads()` map as a compact inventory. The sender uses `Missing(inventory)` to omit those nodes and their ancestors. An unknown, well-formed ID excludes nothing. For selective disclosure use `Closure(roots)`, which fails on missing roots. Inspect the entire closure before releasing it because an author's chain can cross scopes.

Pass the returned nodes to `receiver.Merge(nodes)` as one batch. Every dependency must be present locally or in the batch. Exact replays do nothing. A valid update may arrive in any order. A failure leaves the replica unchanged.

| Result | Next step |
| --- | --- |
| `ErrMissing` | Request the complete ancestry of the missing branch. |
| `ErrFork` | Retain the disputed statements separately for review. Merging never overwrites a head. |
| `ErrInvalid` | Check the ledger pin, identity pins, signature and canonical references. |
| `ErrLimit` | Check the batch and replica size. Each permits 65,536 nodes and 262,144 edges. The roster permits 4,096 authors. |

Save `Nodes()` for a deterministic, parent-first snapshot. Rebuild by merging a snapshot into a new replica with the same pins. Compare `Root()` with a separately authenticated checkpoint to verify exact state. For an extension, check that each trusted head remains in the graph under its original author. A valid earlier prefix can otherwise appear complete. Checkpoint and restore operations that span several calls need application-level synchronization.

## Limits

The graph tracks who signed each commitment and which dependencies they cited. It cannot independently establish truth, intent, permission to act, freshness, or which reasoning model produced a result. Independent replicas can diverge while offline. A fork becomes detectable when branches meet. Operators choose how to handle it.

The graph is memory-resident. Applications supply storage, key custody, transport, admission and disclosure policy. Even commitments reveal link structure, and unsalted hashes of predictable choices can be guessed. Keep independent disclosure groups in different ledgers.

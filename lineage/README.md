# A subject that survives a change of runtime

A name, a phone number and a model can all change. An origin binds a new random nonce to the issuing Nexum authority. Pin its full ID at creation over an independent channel. A second origin under the same authority has a different ID. A verifier who receives a first pin from an untrusted snapshot has no way to tell a replacement from the original.

## Write and resume

1. Create an origin with `lineage.New(key)`. Persist the origin and keep the key with its home authority.
2. Choose a scope digest and use `Origin.Record` with the last durable private head, relevant causal parents, local bytes, and an optional shareable summary. A scope can identify a nested task. Include any evidence digests and revision intent in the local bytes.
3. Under the home lock, validate the entire candidate with `Restore` and atomically persist it **before** returning a signed event. Retain the new head independently. The package never writes a file or chooses which statements a caller may sign.
4. On wake, call `Restore` with the expected origin ID and last trusted head. Wrong order, missing dependencies, competing successors, altered bodies or stale snapshots stop the read. A new inference process only needs an approved projection.

## Share one statement

`Publish` requires a separate issuer signature on an audience-specific ledger. A summary must already have been committed when the private event was made. Each audience has its own chain. `VerifyShared` checks the private signature, the disclosed summary against its commitment, the publication signature, audience, parent closure of the shared ledger and the independently pinned public tip. Each disclosed source must have a distinct private predecessor within that audience chain. This rejects a repeated source, two competing first decisions or two successors of the same hidden decision. Retry a delivery by resending the existing publication. A holder of the private graph can check exact inclusion of the source ID.

The proof reveals the issuer, summary, opaque scope and dependency IDs. Repeated disclosures can be linked. It withholds the original body and its random salt. Public readers cannot infer the truth of a claim, check unseen private ancestors or determine whether a newer event exists. Anyone who can read a disclosure can repeat it. Encrypt the transfer and minimize metadata. Publishing is a separate consent decision.

## Resolve a live endpoint

Use `Origin.Reference()` as the subject of an identity binding. Build the endpoint from a verified native credential. Collect independent signatures with `identity.Draft` and `Countersign`. `VerifyRoute` checks issuer, subject, audience, expiry, current registry head and current endpoint ownership through a verifier-controlled resolver. No ledger node grants access or appoints a new authority. Rotate endpoint bindings with the identity package. Loss of the issuing key still requires a separately designed recovery policy.

Use [decision](../decision) for joint graphs and [packetmux](../packetmux) for interleaved streams. Run `go test -race ./decision ./lineage ./packetmux`.

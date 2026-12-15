// Package session maintains a private Nexum ProtocolStore, AccordStore,
// adapter Outbox, and authenticated per-peer convergence stores beside a
// caller-supplied profile path (profile.agreement-key, profile.agreements,
// profile.accords, profile.outbox, profile.peersync, profile.handoffs, and
// profile.v3).
//
// Signed Nexum protocol, handoff, Accord, and v3 envelopes are encoded with
// the preserved comlink-agreement-v1, comlink-agreement-v2, and
// comlink-agreement-v3 wire prefixes and the comlink-agreement-ack/v1 and
// comlink-causal-sod/v3 signing and hashing domains so existing peers and
// on-disk stores remain byte-compatible across transports. Only signed Nexum
// objects are persisted or emitted; transport framing and chunking remain with
// the caller.
package session

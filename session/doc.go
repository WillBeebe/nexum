// Package session maintains a private Nexum ProtocolV3Store, AccordV3Store,
// adapter Outbox, and authenticated per-peer convergence stores beside a
// caller-supplied profile path (profile.agreement-key, profile.agreements,
// profile.accords, profile.outbox, profile.peersync, profile.handoffs, and
// profile.v3).
//
// Signed Nexum V3 protocol, handoff, public/sealed/threshold Accord, CausalSoD,
// and streaming-report envelopes are encoded exclusively with the
// comlink-agreement-v3 wire prefix and the comlink-agreement-ack/v1 and
// comlink-causal-sod/v3 signing and hashing domains. Retired V1/V2 envelopes
// are rejected fail-closed. Only signed Nexum objects are persisted or emitted;
// transport framing and chunking remain with the caller.
package session

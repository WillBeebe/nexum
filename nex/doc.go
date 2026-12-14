// Package nex is the local Nexum agreement and delegation framework: purpose,
// signed admission, scoped roles, work/failure evidence, independent witness,
// and enforceable return/handoff. Protocol requires no amount or token.
// Legacy bilateral contracts and consent-gated encrypted artifacts remain available.
// It uses the same kernel as Nexum's internal callers. No service is required.
//
// Contract callers must serialize access; Store serializes local durable operations.
// Store checkpoints and signed operation results survive process restarts.
// Callers supply a trusted clock and separately protected storage key. Identity
// keys and custody remain in the caller's process. This package does not provide
// durable currency custody, distributed consensus or protection from its host.
//
// # Live audio
//
// [SignAudioFrame] emits an independently signed [SignedPacket] for each
// 20 ms of mono PCM. Give each speaker a fresh [AudioTrack] per stream and
// each listener one [AudioReceiver] per incoming track. This allows overlapping
// speakers, missing frames and reordered delivery. The transport provides room
// admission, confidentiality, clock alignment and playout.
//
// # Nexum all the way down
//
// Every level could use the same underlying agreement primitives.
//
// Every participant maintains local sovereignty.
//
// Every relationship is voluntary.
//
// Every institution can establish relationships with other institutions.
//
// And crucially, the entire planet never needs to agree on anything simultaneously.
package nex

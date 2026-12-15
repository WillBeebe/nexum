# Interleaving bounded Nexum packet streams

Use `Pack` to produce a sorted directory of signed manifests and a round-robin sequence of ordinary signed packets. The application chooses channel IDs and packet kinds. Distribute the complete directory fingerprint and sender identity over an authenticated path. Keep private material on an encrypted transport.

Pass the expected fingerprint, author and directory to `New`. Call `Accept` in order within each channel. Different channels can arrive at independent rates. `Missing` reports unfinished ranges. `ReadAll` releases payloads together after all manifests verify. The receiver accepts up to 64 channels, 16 MiB of payload and 16,384 packets. Duplicate or out-of-order packets fail within a receiver. Pin a new directory and track completed directory IDs across sessions when replay matters.

This finite transfer path is independent of the existing live audio protocol. A caller can carry the origin on one channel and a selective decision history on another. The application still verifies the meaning and authorization of the reassembled payloads.

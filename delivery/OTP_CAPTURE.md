# Typed message provenance in isolated captures

Native queues may provide `Attempt.MessagePurpose` from the original admitted
message. Empty is the unchanged legacy/unclassified profile. This additive
metadata must not be inferred from rendered content and grants no authorization.
The existing PostgreSQL owner obtains it from its authenticated intent binding,
without a query or storage change.

`CaptureSender.ClearOTP(ctx)` removes only the seven registered native OTP
purpose values from that exact in-memory instance and returns the actual
bounded count. Empty repeats return zero. Unclassified, unknown-prefix and
non-OTP attempts remain unchanged. The existing native mutex serializes sending,
snapshotting, clearing and closure; removed content releases only its capture
attempt/memory budget. Caller snapshots, queue records, provider receipts,
server challenges, other captures and files are untouched.

The existing production rejection of `CaptureSender` is unchanged. Capture
acceptance and content clearing are not provider delivery or authentication
evidence. The new purpose bytes count toward the existing memory budget and
are cloned with the rest of captured sensitive content.

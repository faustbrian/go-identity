# Changelog

## Unreleased

- Define safe, adapter-neutral inventory metadata for grants and their derived
  sessions. It represents lifecycle state, not authorization to use a child.

- Reconstruct original typed Start and Stop results from direct or approved
  activation history without issuing credentials or extending retained deadlines.

- Reconstruct a typed denied Grant from its original pending request and
  ordered partial approvals, preserving private evidence and the original deadline.

- Reconstruct a typed revoked Grant from its original request, decisions and
  activation, preserving the relevant original expiry and private evidence.

- Define the native typed Approval result as the original post-command
  quorum and version, with decision metadata but no private reasons.

- Define the native typed Request result as the original pending Grant, not
  its current lifecycle state or authority to activate.

- Allow an explicitly selected no-approval policy to construct bounded direct
  activation metadata without a pending version or any approval decision.

- Bind a selected approval quorum to new requests. Keep one-reviewer
  request digests unchanged; for a larger quorum, require every distinct
  retained approval before the pure activation transition.

- Add an exact approved-to-active decision with fixed scope and immutable
  actor, target and parent-session lineage. Active expiry cannot outlive
  the original authorized duration or parent session.

- Add immutable bounded impersonation request binding and versioned pending
  grants for the selected M24 direct-Go consumer profile.
- Add exact-intent distinct non-target approval with fixed fifteen-minute expiry,
  redacted reasons, deterministic persistence reconstruction and stable errors.
- Session issuance, authentication, authorization and durable execution remain
  outside this storage-neutral module; full impersonation is not delivered.

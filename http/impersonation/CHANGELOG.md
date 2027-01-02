# Changelog

## Unreleased

- Every time range check bounds the year in UTC. A time inside year 9999
  only in its own zone, which is year 10000 in UTC, is now refused like its
  UTC instant. Behaviour is unchanged for UTC inputs.

- Require the shared audited administrative quota for approved-grant HTTP
  Start, including keyed retries. Charge the authenticated original actor
  before retained command lookup; quota denial reveals no correlation or cookies.

- Add opt-in HTTPS direct Start for an explicit no-approval policy. It binds
  the exact target, private reason, duration and scope under one shared quota
  and idempotency key. Only the first acknowledged commit can issue the child
  cookies. The selected Stop, Revoke and Quorum profiles recognize direct
  active version one and no reviewers.

- Add opt-in keyed HTTPS approval of one exact grant version. An authorized
  retry returns its original pending or approved receipt; no credential is issued.

- Add opt-in keyed HTTPS requests for pending impersonation grants. Exact
  authorized retries recover the same receipt without issuing a credential.

- Expose opt-in HTTPS grant revocation for fixed and configurable approval
  profiles. Return only bound terminal status, version and command metadata;
  do not issue, clear or expose credentials or disclose the private reason.

- Add explicit configurable-quorum HTTPS selectors that check the native
  lifecycle versions for Start, Deny, and Stop, and expose bounded distinct
  approvals in the quorum view. Keep the fixed-one selectors unchanged.

- Add an opt-in HTTPS quorum read for the native single-approval profile.
  Require the original administrator cookie and shared audited admin quota.

- Add opt-in HTTPS pending denial using the original ordinary session,
  the shared audited admin quota, and a metadata-only terminal response.

- Add opt-in approved-grant keyed Start and combined Start/Stop selection.
  Only the original committed native call sets the paired child cookies;
  receipt-only retries leave transport untouched.

- Add an opt-in HTTPS cookie self-stop route with separate child CSRF and
  exact commit-gated child-cookie deletion. Leave the ordinary session
  untouched.

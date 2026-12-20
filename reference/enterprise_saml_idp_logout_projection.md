# Inbound IdP LogoutRequest projection

The existing optional SAML request-only or combined SLO graph remains the sole
selection. Reference forwards the native typed error unchanged and snapshots
every `LocalRevocation` into the HTTP owner result before checking errors.
Fresh signed reply fields are added without replacing the local projection.

No session data is added to HTTP wire. Error responses, response-less exact
replay, guarded signed POST forms and optional opaque RelayState retain their
existing behavior. The result slice is an explicit typed projection, not a
second local-session selector, revocation command or authority source. No new
configuration, shared fixture hook or provider-specific integration is needed.

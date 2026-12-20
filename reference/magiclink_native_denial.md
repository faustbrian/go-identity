# Native magic-link callback denial

Select the existing `MagicLink`, `PreAuth` and `HTTPMagicLink.Consume` graph
profiles to expose the native consuming callback. No new option is needed for
native denial classification. A typed native denial returns HTTP 403 `denied`
without session cookies, CSRF/MFA credentials or a retry hint. The original
command outcome remains authoritative; denial does not imply rollback.

`TestReferencePostgresMagicLinkNativeDenialHTTPS` exercises the selected graph
with real PostgreSQL and verified loopback HTTPS: encrypted delivery, scanner
nonconsumption, supersession, foreign-browser denial with unchanged use/session
state, original-browser authentication, session read/logout and replay without
credential redelivery. It does not prove a distinct expired-link response:
the upstream capability origin adapter currently returns a generic native
denial for expired proofs.

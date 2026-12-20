# SP SAML logout error composition

The existing optional SAML logout graph remains the only selection. Reference
forwards each native SP start/response error unchanged and retains its exact
`LocalRevocation` in the corresponding HTTP owner result, even alongside an
error. Native `saml.LogoutError` permits explicit `errors.As` outcome inspection
without losing original cause classification. Pre-selection invalid relay
input returns the distinct `saml.InvalidLogoutRequestError` without a session.

There is no new route, runtime option or transport error payload. Existing SLO
HTTP statuses, guarded redirects, replay behavior and withheld cookies/session
data remain unchanged. The additive HTTP response result projection is not
implicitly serialized. Local unknowns require original-owner reconciliation;
a provider error cannot promote them to committed. IdP-initiated plural local
revocation errors remain outside this selected SP profile.

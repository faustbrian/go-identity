# Opt in to SP SAML without wire RelayState

Keep the normal explicitly configured `EnterpriseSAML` and
`HTTPEnterpriseSAML` graph and select only:

```go
configuration.EnterpriseSAML.Profile.OmitRelayState = true
```

Reference derives HTTP wire selection from that same immutable native profile;
there is no second option to drift. With HTTP unselected, no route appears.
Default false preserves the existing RelayState-required profile and pending
legacy bytes. Keep original configuration available for outstanding starts.

Start still commits a signed AuthnRequest and original one-use capability.
Its URL contains `SAMLRequest`, `SigAlg` and `Signature`, but no RelayState.
The exact-path original frontchannel cookie is still mandatory. The ACS accepts
one bounded `SAMLResponse` member only; empty, foreign or duplicate RelayState
members cannot switch modes. OpenAPI describes the selected strict form.

After IP admission, native reads bounded unverified `InResponseTo` only to locate
original encrypted custody using the existing unique start key. Original
browser, acknowledged start, current installed issuer/signing trust, exact
request/ACS, tenant/provider and replay/capability owners still decide the
protected operation. Only fresh acknowledged settlement delivers the existing
normal session/CSRF cookies. Wrong signature/issuer/request/browser or replay
never creates another session. No external IdP, alternate trust, state table or
new migration is required.

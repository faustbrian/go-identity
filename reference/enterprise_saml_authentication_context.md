# Select signed SAML authentication context

Use the existing opt-in Enterprise SAML configuration and installed provider:

```go
config.EnterpriseSAML.Profile.RequiredAuthenticationContext =
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
```

The Reference graph forwards that exact trusted selection to the existing
SAML wire verifier for both SP login and explicitly enabled IdP login. Empty
preserves the current default. No extra HTTP flag or route is introduced;
`HTTPEnterpriseSAML == nil` still mounts no SAML routes.

Native custody retains the selection through the original SP transaction or
IdP browser confirmation. Missing, foreign or altered signed classes are denied
before replay or session effects; changing configuration cannot drop the policy
from an existing flow. The configured URI is neither derived from form data nor
treated as local MFA, strength, freshness or session authority.

The dedicated `TestReferencePostgresEnterpriseSAMLSignedAuthenticationContext`
uses real signed responses, a local HTTPS listener and disposable PostgreSQL.
It submits correctly signed foreign and absent classes without authority/replay
effects, then exercises the existing selected SP and IdP happy/replay journeys.

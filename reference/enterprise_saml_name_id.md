# Selected SAML NameID format policy

The reference `saml.nameid_formats` setting is a closed ordered allowlist of
emailAddress and persistent. Select it on the existing installed native profile:

```go
policy, err := saml.NewNameIDFormatPolicy([]string{saml.NameIDFormatPersistent})
if err != nil {
    return err
}
config.EnterpriseSAML.Profile.NameIDPolicy = policy
```

This example narrows admission to persistent NameIDs. The zero policy keeps the
original emailAddress-and-persistent behavior. Explicit empty lists, duplicates,
aliases, case changes, whitespace and unsupported formats (including transient)
are rejected. Construction copies input into an immutable comparable value;
later changes to the caller's slice cannot change a live graph's policy.

The same value follows the actual configured provider through native SP and
IdP verifier inputs. Reference composes it with the original signed Response
verifiers. SP role synchronization applies it before mapping roles, and the
native owners also reject unlisted verified evidence before replay/session
authority. The policy cannot come from an HTTP form or assertion field.

Standalone wire consumers select `WithNameIDFormatPolicy` on an existing SP or
IdP verifier. The SP `ProtocolAdapter` retains it with its existing mapped
response profile. No selected policy changes the signed NameID value, format,
qualifiers, session index, route, request correlation or deadline. An
emailAddress format is not by itself a verified local email claim.

Policy JSON roundtrips preserve the selected ordered URI list. Null represents
the existing default, not an explicit empty allowlist. Invalid JSON/configuration
does not replace an existing policy. A default native profile omits the added
field, preserving its legacy JSON bytes.

No additional route, database schema, replay journal, signing algorithm or
provider activation is selected. Existing provider metadata, domain proof,
original frontchannel cookie/RelayState, signatures, independent IdP browser
confirmation and current authority requirements still apply.

`TestReferencePostgresEnterpriseSAMLNameIDPolicy` runs the real existing SP and
IdP Reference journeys with persistent-only selection. The unlisted signed
format is denied before session/issuance/replay effects, then persistent login
completes through the unchanged native owners. Run it only with an authorized
isolated PostgreSQL fixture; no network provider is required.

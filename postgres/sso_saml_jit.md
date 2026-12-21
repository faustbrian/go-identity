# SP-initiated SAML JIT identity prerequisite

`SSOSAMLJITIntentField`, `NewSSOSAMLJITDomain`, and `Work.SSOSAMLJITUser`
select the existing enterprise directory creator for exactly
`SSOSAMLSigninOperation` (`identity.sso.saml-acs`). They add no transaction,
workflow journal, provider verifier, mailbox-linking rule, session issuer or
automatic first-login policy. OIDC and OAuth2 public entry points continue to
reject SAML namespaces and receipts. IdP-initiated confirmation is not selected.

The trusted native SSO owner must first authenticate the configured signed
assertion and mapping, stable NameID subject, explicitly verified mailbox,
current provider and domain authority, opt-in policy versions, original
frontchannel/capability custody and the earliest original evidence deadline.
An emailAddress NameID or a signed unverified email attribute alone is not
verified-mailbox evidence. This structural intent cannot supply those proofs.

Use the exact existing `SSOSAMLAccountProviderNamespace` for the installed
organization/provider and the exact authenticated IdP issuer and subject. HTTPS
and URN entity identifiers retain their original case-sensitive identity tuple;
no alternate issuer or subject normalization is introduced. Prospective user,
account, credential, email and independent authority versions must all be
initial. The digest-only command field binds that complete tuple, normalized
verified email, comparison policy, JIT/membership policy versions and original
deadline. It contains no claim of current authority.

Construct the domain with the existing enlisted identity repository and
identifier comparison/retirement policy. Reuse account, credential, identifier
normalization/retirement history and the protocol-neutral index provided by
`SSOOIDCSubjectAvailabilityMigrationSource`; do not install duplicate history.
`Repository.SSOSAMLSubjectAvailable` reuses that existing bounded live/retired
subject lookup. It is an observation, never a lease on absence or permission to
link an existing user. Apply repeats occupancy checks under the original Work.

After the registered SAML owner consumes its original capability and reserves
its complete replay set, call `SSOSAMLJITDomain.Apply` in the same Work. The
shared creator inserts only an initial active user, verified normalized email,
SAML account/credential and their original associations. Existing or retired
subject/mailbox occupancy refuses creation; there is no email-based linking or
reactivation. Errors poison Work, and every effect must roll back together.

Only that original registered invocation and exact command can read
`Work.SSOSAMLJITUser` for the existing factor and organization owners, including
the original final-commit check. Reconstructed commands, another Work or owner,
another protocol and expired original evidence return no user and poison Work.
The receipt is not a user lookup, session token, authentication grant or renewed
freshness. Successful Apply is provisional until the coordinator commits; an
unknown outcome permits no session disclosure or blind independent retry.

`TestSSOSAMLJITIdentitySharesOriginalWork` is the focused real-PostgreSQL
prerequisite fixture for identity rows, rollback, occupied/retired subjects and
mailboxes, protocol/owner/command/Work substitution and original deadlines. It
does not establish complete SAML first-login callback acceptance. Matching MFA
initialization, ordinary organization membership, native SAML admission and
original recovery, and a dedicated Reference consumer remain downstream work.

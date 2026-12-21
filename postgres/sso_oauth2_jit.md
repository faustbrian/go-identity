# Native enterprise OAuth2 first-login identity prerequisite

`SSOOAuth2JITDomain` selects the OAuth2 profile of the existing protected
enterprise directory creator. It does not enable provisioning in the native
SSO callback or Reference graph. Those consumers remain linked-only until
their own explicitly selected native composition is implemented.

The trusted native SSO owner must establish current opt-in policy and its
versions, exact organization/provider/profile selection, stable identity-endpoint
subject, an explicitly verified mailbox matching the verified routed domain,
and the original evidence deadline. `SSOOAuth2JITIntent` contains structural
metadata, not provider proof, authentication or permission to create a user.
It must not be built by relabelling OIDC claims or fabricating an ID token.

## Native owner composition

Construct `NewSSOOAuth2JITDomain` with the enlisted identity repository and
the existing directory comparison and identifier-retirement policy. Construction
does no I/O and copies retained identifier keys. Install the existing account,
credential, normalization and retirement history first. The retired-subject
index supplied by `SSOOIDCSubjectAvailabilityMigrationSource` already covers
every provider namespace: reuse its selected installed version and checksum
instead of adding another migration or installing it twice.

`Repository.SSOOAuth2SubjectAvailable` is only a bounded primary observation
of exact live and retired subject occupancy. It grants no provisioning lease.
The creator rechecks subject and canonical mailbox occupancy inside the sole
coordinator's original tenant-serialized transaction; an occupied or retired
identity is never automatically linked or reactivated.

Bind `SSOOAuth2JITIntentField` into the original callback command, using an
initial `ProviderAccountAdmission` in the `sso.oauth2.v1.<64 lowercase hex>`
namespace and the existing OAuth2 account fields. Invoke `Apply` only in the
native callback Work after its original OAuth2 state was provisionally consumed.
The owner verifies exact command custody, contributor/lifecycle, repository
enlistment, intent digest and original deadline before creating an initial
active user, verified normalized email and SSO-owned account/credential.

Borrowed native consumers may read `Work.SSOOAuth2JITUser` only from that same
Work and original invocation/command, including its original final commit
check. The receipt is ephemeral, not persisted, reconstructible, transferable
or renewable. An expired deadline, another Work, another participant or protocol,
or a reconstructed command denies. Duplicate creation and any denial poison
Work; the coordinator must roll back all provisional identity rows.

This kernel result is an initial `identity.User`, not an organization member,
factor initialization or session. Organization, MFA, SSO and Reference must
consume the published OAuth2-specific receipt through their native owners;
this prerequisite creates no alternate authority, transaction, token custody
or protocol engine. The OIDC public intent, digest, namespace, migration history
and operation remain unchanged, and no SAML JIT profile is added.

## Focused proof

Offline tests cover native intent binding, foreign/non-initial metadata,
unowned composition and diagnostic redaction. Integration tests reuse the
existing `newAccountAuthorityStore` fixture with an explicitly task-owned
loopback PostgreSQL cluster and disposable databases. They assert the exact
initial directory graph, commit/rollback, same-Work command receipt, duplicate
creation denial, protocol separation, original consumption/deadline and
live/retired subject/mailbox occupancy. Existing OIDC native tests exercise
the shared creator unchanged. No provider, exchange, token, membership, factor
or session workflow is executed by these kernel tests.

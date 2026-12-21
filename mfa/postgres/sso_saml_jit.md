# SP-initiated SAML JIT initial-factor consumer

`InitializeSSOSAMLJIT` calls the existing initial-factor owner only for the
initial active user actually created by `SSOSAMLJITDomain.Apply` in this
original registered SP-initiated SAML callback Work. It consumes the public
Kernel's `Work.SSOSAMLJITUser` receipt, never a supplied user or missing row.
OIDC, OAuth2, reconstructed commands, foreign invocations and returned Work
cannot supply that authority. It does not enable IdP-initiated provisioning.

Call it after identity creation and before session creation. The existing
authority inserts version `1`, zero active factors and the original command
ID exactly once. It never upserts, resets state, creates an MFA credential,
or starts a transaction. Propagate every error to the original coordinator
so identity and factor initialization roll back together. The native SAML
purpose is exactly `identity.sso.saml-acs`; no other spelling or protocol
purpose is accepted. Assertion verification, provider, membership and session
admission remain with their current native owners.

## Schema first, explicit activation second

`SSOSAMLJITFactorMigrationSource.Base` must include the complete existing
`SSOOIDCJITFactorMigrationSource` and `SSOOAuth2JITFactorMigrationSource`
histories and other selected suffixes. Preserve their installed versions,
checksums and original online/offline choices. Shared provenance schema does
not select an OIDC or OAuth2 login route.

Allocate three later versions in the same caller-owned MFA namespace:

| Step | Installation behavior |
| --- | --- |
| Expansion | Atomically adds nullable `sso_saml_initialized_purpose`, a fixed-purpose command FK and a replacement exclusive four-branch CHECK, both `NOT VALID`. A five-second lock timeout bounds metadata-lock acquisition, not statement duration. No backfill or table rewrite is requested. |
| Validation | Validates the new CHECK and FK separately from the exclusive metadata transaction. The caller must bound the migration context. |
| Unique index | Builds the SAML partial command index concurrently outside a transaction. The caller owns duration, I/O headroom and interrupted/invalid-build recovery. |

Install all three before enabling this helper. The exclusive CHECK permits
exactly one legacy, OIDC, OAuth2 or SAML provenance branch. Existing purpose
CHECKs, protocol FKs/indexes, stored rows and installed migration bytes remain
unchanged. The SAML FK binds the exact original tenant, command ID and purpose;
its partial unique index prevents one SAML command initializing two users.

`LoadOffline` selects a distinct final transactional index step only before
installation, for explicitly quiescent writers. It blocks writers through
transaction end. Never substitute it over installed online history or adopt
an existing index name as proof of validity. After an interrupted concurrent
build inspect index validity and use the migration owner's explicit recovery.

Optional magic-link, username, passkey, OAuth and One Tap suffixes retain
their existing ordering and coexist with the separate SSO columns. Legacy
writers/readers remain usable through expansion and after installation.
Code rollback can leave additive schema installed; no destructive down
migration is supplied. This library does not migrate or enable a live service.

## Focused proof boundaries

The dedicated registered native fixture uses the real Kernel coordinator,
public SAML creator, actual one-use capability and MFA storage. It checks
initialization, original replay once, protocol separation, command/invocation
custody, duplicate refusal and atomic rollback. Migration fixtures retain
populated legacy/OIDC/OAuth2 rows through online/offline installation and
check fixed purpose, FK, exclusivity, unique command and optional suffixes.

The bounded INSERT fixture uses synthetic native bindings and 5,000 factor
rows: 3,500 legacy and 500 each OIDC, OAuth2 and SAML, split across dense/sparse
tenants (4,500/500). This retained-writer mix exercises the actual constraints
and indexes, not a claimed production distribution. It records actual SQL,
bindings, usable indexes, EXPLAIN/FK effects and ten warm samples per insertion
shape/tenant versus the retained OAuth2 shape. All measured writes roll back.
It makes no production latency or speedup claim.

These are prerequisite tests, not full SAML protocol, organization membership,
session or Reference first-login proof. Those consumers must explicitly select
the initializer and retain their own current provider/assertion/policy fences.

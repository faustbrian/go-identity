# Native enterprise OAuth2 JIT initial-factor consumer

`InitializeSSOOAuth2JIT` initializes the existing MFA authority only for the
initial active user actually created by the original native enterprise OAuth2
callback. It consumes the published kernel's `Work.SSOOAuth2JITUser` receipt;
a supplied user, missing factor row or OIDC receipt cannot substitute for it.

Call it after `SSOOAuth2JITDomain.Apply` in the same original protected Work,
before any session is issued. It inserts version `1`, zero active factors and
the original command ID once into `identity_mfa.factor_authorities`. It never
upserts, resets a generation, creates an MFA credential or recovery code, or
starts another transaction. Propagate every error so the sole coordinator
rolls back identity and factor initialization together. Returned Work and
reconstructed commands cannot retain initialization permission.

The native OAuth2 command purpose is exactly `identity.sso.oauth-callback`.
It is not the OIDC purpose and is not spelled `identity.sso.oauth2-callback`.
Current provider/endpoint evidence, verified-domain routing, organization
membership and enrollment policy remain with their native owners.

## Explicit schema prerequisite and rollout

`SSOOAuth2JITFactorMigrationSource.Base` must include the complete existing
`SSOOIDCJITFactorMigrationSource` provenance infrastructure and all other
selected history. This does not select or enable an OIDC login route. Reuse
the installed version/checksum prefix, including its original online/offline
index choice; do not install that prefix twice or rewrite old steps.

Allocate three later versions in the same caller-owned MFA migration namespace
and apply them before enabling a consumer of this initializer:

| Step | Effect and lock behavior |
| --- | --- |
| Expansion | Adds nullable `sso_oauth2_initialized_purpose`, a fixed-purpose command FK and a replacement exclusive-branch CHECK, both `NOT VALID`. One atomic metadata transaction uses a five-second lock-acquisition timeout; no backfill or table rewrite is requested. |
| Validation | Validates the new CHECK and FK separately from expansion, without retaining its exclusive metadata lock. The caller must bound the migration context. |
| Unique index | Builds the OAuth2 partial command index concurrently outside a transaction. The caller owns duration, I/O headroom and recovery of interrupted or invalid builds. |

The exclusive provenance CHECK permits exactly one of legacy signup, OIDC or
OAuth2 provenance. Legacy purpose CHECKs, OIDC's fixed callback purpose, FK and
unique index remain enforced. The new OAuth2 FK binds the exact original
command purpose; the partial unique index prevents one OAuth2 command from
initializing another user's factor authority. Existing state and all installed
migration bytes remain unchanged.

Optional magic-link, username, passkey, OAuth and One Tap signup suffixes keep
their existing ordering requirements. Their legacy purpose CHECKs coexist
with the separate SSO columns; narrower legacy suffixes must not replace a
previously selected wider signup policy.

`LoadOffline` is an explicit pre-installation choice for quiescent writers.
Only the new final index step's SQL, transaction mode and checksum differ;
its ordinary index build blocks writers through the enclosing transaction.
Do not substitute it over an applied concurrent step. An interrupted online
build requires checking `pg_index.indisvalid` and explicit invalid-index
recovery; an existing name is not proof of installation.

Reverting code can leave this additive schema installed. No destructive down
migration or factor-state backfill is provided. Old consumers remain usable
through expansion and after installation; this helper is unused until a
native consumer explicitly calls it.

## Verification and limits

The integration fixture reuses the existing registered synthetic native
OAuth2 preparation participant, real kernel coordinator, public directory
creator, real one-use capability participant and actual MFA tables. It does
not fabricate the kernel receipt. The tests cover successful initialization,
original replay exactly once, pre-creation denial, OIDC separation, foreign
invocation/command custody, duplicate initialization and atomic rollback.
Separate tests cover populated online/offline migration, immutable history,
exclusive provenance, FK/command uniqueness and optional legacy/OIDC
coexistence. No provider, membership or session operation is executed.

The bounded query check executes the actual single-row INSERT with native
`string`, `string`, 16-byte `[]byte`, `string` bindings on PostgreSQL 18.
Its disposable 5,000-row native schema contains 4,000 legacy, 500 OIDC and
500 OAuth2 authorities across dense/sparse tenant populations of 4,500/500.
It records native plans, valid indexes, FK triggers and ten repeated samples
per profile/tenant against the existing OIDC insertion shape. Every measured
write is rolled back; the test does not impose an arbitrary latency threshold
or claim production-scale performance or a speedup.

This is the initial-factor consumer only. The production SSO first-login
callback, organization membership and selected Reference composition still
need their own native integration. No end-to-end first-login or usable-session
claim follows from this unit.

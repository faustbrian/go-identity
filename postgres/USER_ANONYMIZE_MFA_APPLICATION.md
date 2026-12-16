# Apply an existing native MFA anonymization acknowledgement

This opt-in kernel consumer applies only an authenticated already-durable
`identity/mfa` acknowledgement. It does not implement native MFA completion,
create evidence from cleanup counts or missing rows, acknowledge WebAuthn or
Passkey, or terminalize the account. A trusted same-primary native store must
provide the complete original evidence through `UserAnonymizeMFACompletionSource`.
No such native completion owner is supplied by this prerequisite.

## Schema before activation

Install the existing session, cache and locale application histories first.
Select `UserAnonymizeMFAApplicationMigrationSource` with two fresh increasing
versions, after both locale phases. Apply expansion and validation in separate
transactions in an earlier schema rollout, before selecting the new application
code. The library does not automatically run migrations or activate consumers.

Expansion replaces only the supported-owner CHECK with the exact existing three
owners plus `identity/mfa`, preserving the same table, primary key, frozen
consumer foreign key and immutable application guard. `NOT VALID` avoids a scan
under the brief exclusive metadata lock; `lock_timeout='5s'` bounds waiting.
The next step validates existing rows under PostgreSQL's validation lock, which
does not exclude ordinary readers/writers. There is no data backfill. Old
session/cache/locale binaries continue to use their unchanged rows and queries.
Disabling the new consumer leaves its retained evidence readable; the migration
is forward-only, with no destructive rollback or acknowledgement rewriting.

## Apply and recover

Construct `NewUserAnonymizeMFAApplication` with the original frozen consumer
contract, retention revision, bounded maximum duration and trusted native store.
Call `Apply` only from dispatch authorized for the exact tenant, user, cascade
and generation. The existing kernel admission locks validate the original
committed command, trigger, consumer and retention contract. Only an applied
MFA acknowledgement with matching positive checkpoint and mutation revisions
can be projected. Silence, errors and pending/not-applicable evidence are not
completion. A later legal hold does not erase a genuinely earlier committed
receipt; this operation performs no erasure and cannot grant held cleanup.

Retry the identical scope after a lost response. An unchanged original proof
returns the original application; different evidence cannot replace it.
`ErrUserAnonymizeMFAApplicationOutcomeUnknown` requires exact `Status` or retry,
not a successor generation. `Status` reads the retained kernel application
without calling the native source, even if the source is no longer available.
`ErrUserAnonymizeMFAApplicationAbsent` proves only application absence.
All other required consumers and the account's pending state remain unchanged.

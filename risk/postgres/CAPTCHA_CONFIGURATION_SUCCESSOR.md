# Selected CAPTCHA configuration revision 2 to 3

This opt-in profile changes only an already enabled site's authenticated
verifier configuration from revision 2 to revision 3. Use
`NewCaptchaSiteConfigurationSuccessor` with the existing
`CaptchaSiteConfigurationChangeConfig`, then pass the returned owner to
`NewCaptchaSiteConfigurationChangeExecutor`. The current/next custody must
share the existing provider, site, API/configuration scope, policy, evidence
key, replay keys and any provider-secret custody. A normal expected-hostname
change is configuration; this profile neither rotates a secret nor calls a
provider. The constructor performs no IO.

The legacy constructor remains exactly revision 1 to 2. A successor cannot
provision genesis, disable or re-enable a site, rotate a secret, or advance
beyond revision 3. Existing service/tenant/site admission, current actor epoch,
original Coordinator, native Work, protected audit and canonical
`captcha.configuration_changed.v1` outbox remain the owners. Retain the
original prepared command through retries; do not prepare a replacement after
an unknown acknowledgement.
Keep each original immutable current/next custody pair and its corresponding
executor available for retained-command recovery. The A-to-B command belongs
to that original owner, not to the B-to-C successor owner.

## Schema and rollout

Install the existing configuration schema (and any selected secret schema)
first. Allocate two new, ordered forward versions for
`CaptchaSiteConfigurationSuccessorMigrationSource{Schema, Version,
ValidationVersion}`. The install phase adds same-owner immutable participant
linkage and a bounded exact configuration-only CAS guard. The separate
validation phase validates the expanded checks. Both use a two-second lock
timeout and a five-second statement timeout; a timeout aborts that migration
instead of waiting indefinitely. There is no backfill or destructive down
migration. Existing migration bytes and the old shared 1 to 2 trigger function
are preserved.

Apply both schema phases before selecting the new runtime profile. Upgrade all
recovery readers before advancing any site to revision 3: old readers cannot
reconstruct the original revision 1 to 2 result from the latest row alone.
Reverting selected application code does not reverse retained history or make
an old reader suitable for a site already at revision 3. Keep the compatible
recovery reader and schema; stop new selection instead of deleting evidence.

The new `captcha_configuration_effects` records are native participant
evidence, not a second command/result journal. They retain only the original
command/event, resulting revision and keyed verifier identity. The schema
permits at most two records per tenant/site, for results 2 and 3. On the
selected transition, the original revision-2 linkage and new revision-3 linkage
are retained in the same Work as the CAS, required audit and lifecycle effect.
Any failure rolls them all back. Existing Coordinator fingerprints, original
outcomes, current authorization and recovery continue to control replay. No
raw provider credential, token or hostname is retained in this table. Do not
log keyed verifier identities or provisioning SQL.

## Focused proof

`TestCaptchaConfigurationSuccessorNativeProduction` exercises ordinary
synthetic hostname configurations A to B to C using the production audit and
outbox contributors. It checks both original commands' exact retained results,
canonical versions, no duplicate effects, required-outbox rollback, optional
secret-schema coexistence and upgrading already-committed 1 to 2 history.
No CAPTCHA issuance or provider invocation is needed for these tests.

For bounded query evidence on an exclusively owned disposable PostgreSQL
cluster, also set `IDENTITY_CAPTCHA_SUCCESSOR_QUERY_EVIDENCE=1` and select the
`query-evidence` subtest. It uses 30,001 synthetic site rows and 30,000 effect
records only to model index cardinality; copied synthetic linkage is not
behavioral command-outcome proof. Plans omit literal conditions, and session
statement logging disables parameter values. Count the server statements
between the dedicated execute markers: native Work uses extended `ExecParams`
directly, which a pgx query tracer does not observe. The ordinary fixture site's
production-contributor command and recovery checks remain the behavioral proof.

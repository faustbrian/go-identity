# Selected email anonymization checkpoint

`LifecycleCheckpointContributor.ContributeLifecycle` is the injected,
storage-neutral email lifecycle port. This first native profile supports
`LifecycleCheckpointAnonymize`. The separately selected [deletion checkpoint](deletion-checkpoints.md)
is not an alias or completion claim for this path. Export remains separate.

The command binds the original tenant, subject, cascade snapshot, generation,
command, frozen post-admission user version, privacy epoch, retention policy and
contributor version. Structural validation grants no erase authority. The native
adapter locks the actual committed pending admission, original event, selected
consumer contract fingerprint and current lawful hold.

The existing directory owner retires the complete exact email set, bounded by
the native directory's 128-identifier limit. Every retirement retains the
original identifier/verification versions, existing keyed reuse digest, key
version, removal marker and cooldown. All rows use the same original command;
no child command independently authorizes anything. Overflow or mismatch fails
atomically. Phone and other subjects are outside this effect.

Pending admission already advanced identity/identifier authority and denied
ordinary writers. Cleanup does not impersonate active-account address removal,
apply last-reachable policy to that blocked account, or advance the frozen user
version on which other consumers rely. Its bounded caller owns the transaction.
The directory effect alone returns provisional metadata, not acknowledgement.

The email adapter persists its terminal checkpoint in the same transaction as
all retirement/removal effects. It binds the complete command, policy and
contract fingerprint, canonical retired-set content digest, count and original
authenticated acknowledgement. The digest covers sorted identifier IDs,
record/verification versions and native keyed value digests, not raw addresses.
The immutable checkpoint table contains no verification bearer.

Holds return `pending` without effects. A known commit returns `applied`, or
`not-applicable` only for actual absent email. Commit uncertainty returns
`outcome-unknown` with no digest/acknowledgement. Reconcile with the identical
command; its original committed checkpoint is authenticated before considering
the now-empty directory. Retry and worker reconstruction return original
evidence, not a new absence or newly signed receipt. This does not apply the
receipt to the identity owner or settle other consumers.

## Native schema order and compatibility

Install the existing pending-cascade and identifier-retirement histories.
`EmailAnonymizationRetirementMigrationSource` first builds the native
`(tenant_id, command_id, identifier_id)` unique index concurrently, outside a
transaction. A separate short `lock_timeout`-bounded metadata cutover attaches
that prepared index and drops the former command-only unique constraint. The
primary key/payload columns remain unchanged; no backfill or destructive down
exists. Inspect/drop an invalid concurrent index before retrying through the
normal migration runner; `IF NOT EXISTS` does not prove a usable index. Install
this expansion before selecting the new batch consumer.

Ordinary single-identifier writers retain their exact command journal,
fingerprint and one-target Work. Their explicit-column inserts remain valid.
Existing reconciliation reads use identifier-scoped existence or bounded reuse
key/digest predicates; none assumes one row for an arbitrary command or uses
`ON CONFLICT(tenant_id,command_id)`. Old binaries remain compatible with the
expanded native history. Reverting code retains committed history.

Finally install `email/postgres.LifecycleCheckpointMigrationSource`, adding only
the email-owned checkpoint table. `NewLifecycleCheckpointContributor` borrows
the primary, copies trusted policy/evidence keys and starts no work. Its maximum
invocation duration is 1ms..5s; earlier caller deadlines win.

## Reference

On an initialized anonymization graph,
`FeatureSet.EmailLifecycleCheckpoints(config)` returns a graph-lifetime-bound
direct Go worker using the same primary and original native admission. It adds
no HTTP route, default selection, background worker, generic callback or second
lifecycle authority. Schema installation remains explicit.

The dedicated composed proof creates a second address through actual managed
email verification-send and fresh password proof. Attachment advances identifier
authority: the old session must deny; genuine new password signin restores
custody for the original passkey/TOTP and anonymization ceremonies. The actor/
target journey is reused. It exercises two-row retirement, current holds,
altered original scope, deferred-commit rollback, retry and reconstruction,
leaving phone/neighbor controls unchanged.

Current email export supplies contact identifiers and current verification
metadata only. Historical verification/redacted delivery export and
identity-owner acknowledgement application remain separate unit gaps. This
checkpoint does not establish full email W2 or W3 qualification.

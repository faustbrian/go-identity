# Selected anonymous display-name transfer

`NewUpgradeService` remains a no-transfer owner. Its KeepTarget decisions do not
import guest identifiers or data. `NewUpgradeServiceWithDisplayNameTransfer`
explicitly adds just one decision: `profile.display_name` with `KeepSource`.
Other KeepSource decisions, Merge and Reject remain unsupported. No replacement
name is accepted from a request, callback or application mapping.

Supply the real source and target `identity.AttributeSchema` documents plus
the source display field. That field must already be an output-readable Public
system-owned scalar string admitted by anonymous signin. A Personal field
cannot be relabeled during upgrade. A consumer that needs different anonymous
visibility must select a separate source schema at signin, retaining the actual
permanent account's target schema. Existing complete target attributes must be
present under that target schema.

The service retains original source/target core versions and the source-name
commitment in its existing encrypted request custody. The public Kernel owner
derives the admitted source value again inside the original protected Work,
updates only the target's built-in profile name with one expected-version CAS,
then disposes the guest. The target's image, complete attributes, verified
identifiers, credentials and security authority epochs remain unchanged. This
does not authorize an application-resource merge or permanent-account takeover.

## Install before selecting the constructor

Use the existing migration runner and unique increasing versions:

1. Install the existing Kernel/profile, password, MFA, capability, session and
   anonymous upgrade histories, then `UpgradeCollisionMigrationSource`.
2. Install `UpgradeDisplayNameMigrationSource`. It atomically replaces only the
   old collision-scope CHECK with the expanded CHECK `NOT VALID`. Existing
   journals and shape/order/uniqueness constraints are unchanged. Its brief
   access-exclusive metadata lock has a five-second lock acquisition timeout;
   it does not scan existing rows.
3. In a separate transaction, install
   `UpgradeDisplayNameValidationMigrationSource`. It scans the existing journal
   under PostgreSQL's validation lock, permitting ordinary reads and writes.
   Its lock acquisition also times out after five seconds. No backfill runs.
4. Only then select the display-name constructor and explicitly request the
   bounded typed decision. Existing applications may continue using the default
   constructor throughout installation.

If either migration fails, leave selection disabled and resume that failed
forward migration through the existing runner. Do not combine their
transactions. Reverting code leaves both compatible suffixes installed; neither
has a destructive down migration.

## Original result and retries

The same native command owns the profile write, one-use consumption, target
proof, guest disposal, session transition, audit and outbox. A required failure
rolls all those effects back. An unknown COMMIT is not a rollback: keep both
original recovery queries and use `RecoverUpgrade` with the original custody.

Only the newly acknowledged original commit may deliver its prospective session.
Same-key replay and recovery return original metadata without another name copy
or credentials. The selected factory preserves legacy no-transfer request/AAD
bindings, so old requests can replay after selection. The default factory can
still recover already committed selected history after selection is disabled;
it cannot execute a new KeepSource upgrade.

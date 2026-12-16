# MFA preparation original-subject attribution

This optional M37 history extends `identity.commands`; it is not an audit,
progress or retirement ledger. Existing preparation and lifecycle guards remain
the owners of declaration, output, replay and disposition. It adds no execution
or erasure authority.

Allocate three unoccupied versions after the original counter-preparation
history. Expansion adds nullable base `text COLLATE "C"` with the existing
directory-ID shape in a `NOT VALID` check, then installs an independent attribution
guard. A separately committed validation phase precedes the nontransactional
`CREATE INDEX CONCURRENTLY commands_mfa_direct_origin_subject` phase. Expansion
has two-second lock and five-second statement timeouts; validation has a short
lock timeout and a runner-owned scan budget. The runner also owns the online
index budget and interrupted-index recovery. No `IF NOT EXISTS` adopts partial
state. The table is not rewritten and no old row is backfilled.

Only after all phases succeed may the optional native writer and reader be
enabled. The native writer obtains the subject from its authenticated typed
`Binding.UserID`, or from the fully validated frozen `MFACompletion.UserID` when
pre-authentication login has an empty binding user. It retains that subject in
the same statement that first retains the declaration or starts preparation.
The original must be pending, with no final plan and no prior declaration,
start marker or ciphertext. The subject and original tenant/purpose/command
identity cannot subsequently change. The database guard validates provenance
timing and immutability, not the encrypted declaration's subject authorization.

The subject lookup uses tenant and subject equality, ordered by command ID, with
the consumer's bounded maximum-plus-one limit. The index deliberately has no
state, ciphertext or retirement filter, so declaration-only, aborted and
already-disposed originals remain visible to the original validators. Other
subjects and tenants do not consume this range's limit. The consuming query
must be measured with its actual typed bindings and representative distribution;
the migration's index declaration is not that performance evidence.

Historical retained originals with NULL attribution remain unproven. Neither
an empty attributed range nor completing these migrations certifies their
absence. Existing exact native committed-origin evidence remains usable, but
unresolved legacy pending/aborted originals keep the applicable cascade held.
Any later legacy attribution requires a separately reviewed original decoder
and original authorization proof; ordinary updates cannot label old retained
preparation. Disabling the optional caller leaves this forward schema in place;
there is no destructive down migration.

Focused checks in the `postgres` module are
`go test . -run '^TestUserAnonymizeMFADirectOriginAttributionMigrationAllocation$'`
and the task-owned local PostgreSQL integration test
`go test -tags=integration . -run '^TestUserAnonymizeMFADirectOriginAttributionMigrationCustody$'`.
These establish history allocation and storage custody, not authenticated MFA
composition, native proof issuance, erasure or whole-platform completion.

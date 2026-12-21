# Selected phone OTP primary with enrolled TOTP

`ReadPhoneOTPMFASigninFactors` observes an existing factor generation for the
explicitly selected phone-MFA service. It permits known-empty metadata for that
service's ordinary fallback and does not infer a missing row or prove TOTP
eligibility. Existing `ReadOTPSigninFactors` remains known-empty only.

The four `RequirePhoneOTPMFA*Factors` functions accept their original concrete
OTP phase handle and the exact `PhoneOTPMFAChallengeContributor`. Before SQL,
they require that phase's frozen selected continuation to match the original
native recipient and factor version. An ordinary phone-SFA plan cannot borrow
this scope merely because it shares an operation/schema or contributor type.

Each fence uses the existing factor-authority `FOR UPDATE` reader with that
unchanged generation, then requires a confirmed TOTP row with retained encrypted
secret. Known-empty, missing, stale, withdrawn or foreign state denies. SMS or
an independently enrolled OTP method cannot substitute for TOTP. The existing
authority-row lock stabilizes factor lifecycle until the owning transaction
closes; it grants no proof, session or renewed validity.

Invoke the counted and reservation fences before SMS comparison/debit, the
current fence before protected effects, and the final fence before OTP
finalization. Return every error to the coordinator. These functions own no
transaction, retry, general Work accessor, continuation or alternate journal.

Offline tests cover bound-observation admission and opaque-handle rejection.
The tagged storage/query test uses the existing owned PostgreSQL fixture and
actual coordinator reads; it does not claim public SMS/phase/service acceptance.
Native phone composition and complete PostgreSQL atomicity remain separate work.

## Original continuation persistence

`PersistPhoneOTPContinuation` is called only from the registered phone owner's
protected Apply, after the coordinator checked the original consuming SMS
reservation. It requires the exact frozen child, browser, subject and TOTP-only
scope, binds the primary to the consuming command and keyed attempt fingerprint,
and reuses the existing confirmed-factor fence and private continuation writer.
It issues neither a session nor another primary credential or durable journal.
The native producer must cap the frozen child lifetime by the original SMS and
browser deadlines and must return every error to the sole coordinator.

Install both stages of `PhoneOTPContinuationMigrationSource` before selecting
this producer. The complete ordered Base must include all installed native
continuation-origin extensions. Known predecessor SQL/purposes are retained;
unknown, substituted or duplicate origin history denies rather than guessing.
Expansion replaces only the known origin check with `identity.phone.signin`
added and `NOT VALID`; a separate transaction validates retained rows. Both use
a five-second lock timeout. No row, immutable scope, attempt budget or old
migration is changed. Code rollback can retain the additive origin; there is no
backfill or destructive downgrade. The tagged origin test proves only populated
native schema compatibility and runner replay, not an authenticated phone flow.

`RecoverPhoneOTPContinuation` compares the original stored scope only through
the exact phone owner's recovery Work and frozen OTP/challenge. Missing rows
supply only that participant's noncommit vote; foreign or corrupt evidence is
Unknown. `ReadPhoneOTPContinuation` returns the original pending metadata after
the native caller authenticates the original browser and the coordinator's
committed result-disclosure policy. It independently checks committed command
lineage and the same frozen scope; it returns no proof and never resets current
state, attempts or absolute expiry. Terminal/expired scope remains historical
metadata, not permission to complete MFA or issue a session. No new journal,
OTP-side decoder or persistence path is introduced.

## Confirmed-factor access path

Install `PhoneOTPMFAConfirmedTOTPIndexMigrationSource` after the selected native
MFA history, before enabling the dependent phone-MFA service. Its one
nontransactional `CREATE INDEX CONCURRENTLY` adds a nonunique
`(tenant_id,user_id,factor_id)` index for the reader's exact confirmed/retained
secret predicate. It changes no row, constraint, old migration or admission
decision. The existing full subject index cannot skip a dense revoked history;
the pending-expiry index selects a different state. A full additional index
would retain that unnecessary history, while changing the query or restricting
factor multiplicity would change the existing contract.

Consumers own migration execution; this library has no application deploy
script. The native runner must honor `TransactionModeNone` and a bounded caller
context. Concurrent construction permits ordinary writes but scans the retained
table and can wait for old transactions; reserve build I/O/disk headroom. An
interrupted build can leave an invalid index and dirty history. Inspect
`pg_index.indisvalid`, remove only the confirmed partial object concurrently,
and perform checksum-bound runner recovery before retrying. Same-name objects
are not adopted. Reverting code can leave this additive index installed; no
destructive downgrade or backfill is required.

The partial index stores no secret bytes. Enrollment/confirmation/revocation
maintains entries as the predicate changes; ordinary `last_step`/`row_version`
updates introduce no new indexed column. Storage grows with confirmed factors,
not revoked history. Production prevalence, write rate and future growth are
unknown; the tagged test records only its actual fixture build, bytes and
typed-query plans/timings. The retained pre-index result uses identical native
SQL and six eligibility cases; successful migration must preserve those outcomes
and reduce examined work without relaxing the plan assertions.

# Selected native verification-history export

The legacy native `NewEmailPrivacyExportContributor` remains the current-contact
projection. The separate
`NewEmailWithVerificationHistoryPrivacyExportContributor` selects a V1 staged
fragment containing persisted canonical email identifiers and their actual
ordered verification metadata. Register only one email contributor per graph.

Install `EmailVerificationHistoryMigrationSource` after native identifiers and
lifecycle positions, before selecting `TrackEmailVerificationHistory` together
with `TrackLifecyclePositions` on every writer in a new-user cohort. Both flags
are explicit native composition. The zero/default configuration is unchanged.
The migration adds empty tables; it neither scans users nor backfills history.
A short local lock timeout bounds referenced-table locks during installation.
Code rollback retains those tables and native facts; there is no destructive
down migration or automatic activation.

Coverage begins at the actual original native user insert, including an account
with no email. A later mutation cannot qualify an older/imported user. Password
and username registration, original registration confirmation, managed email
changes, magic-link signup and native OAuth/SSO creation append metadata inside
their existing Work after successful writes. Their original command, CAS,
proof/session, audit and lifecycle authority remain unchanged. The projection
does not authorize a verification or infer past verification from current rows.

The staged fragment captures the exact positive lifecycle cut under the original
user lock. Capture rechecks that cut, requires birth coverage and validates a
complete monotonic history against the current identifier partition. Missing
coverage, broken chains, scope/cut mismatch or overflow fail closed without
staging a usable prefix. The profile admits at most 128 current identifiers and
256 historical transitions, matching the native WorkRows bound; it does not
truncate a larger history. Numeric identifier versions are ordered numerically,
not by their exported decimal text.

History includes only opaque identifier/command IDs, versions, state, removal
marker and original database timestamps. It contains no previous email values,
OTP, verification link, risk/provider payload or normalization policy. These
subject-linked metadata are not anonymous data. Current values retain their
persisted canonical representation; export does not rerun address policy.

The existing owning privacy-export transaction stages the exact bytes and
digest into encrypted retained fragments. Later legitimate email changes do
not recapture or rewrite an earlier snapshot. This selects no public privacy
request route, whole-export qualification, delivery metadata or lifecycle
erasure of the newly retained history. Those remain separate unit requirements;
this finite profile alone does not establish full email W2/W3 closure.

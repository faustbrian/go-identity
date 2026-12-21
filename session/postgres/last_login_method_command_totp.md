# Password/TOTP durable last-method preferences

Use `NewPasswordTOTPLastLoginMethodPreferenceExecutor` with the original
`LastLoginMethodPreferenceExecutorConfig` when the selected browser profile
supports both ordinary password fallback and completed password/TOTP sessions.
Retain the same native primary reader, trusted password admission profile,
self-policy, privacy namespace/notice and named cookie CSRF keys. The reader must
actually support both source kinds if the application exposes both. Install the
existing optional last-method, erasure and preference histories first.

The explicit constructor delegates all ordinary configuration validation and
borrows the original pool/dependencies. It adds only current password/TOTP source
admission; it does not issue authentication or select another factor method.
The ordinary constructor still rejects MFA, and unconfigured tracking/privacy
remains unchanged. Observation policy and the successful signin writer are
separate original owners, not activated by this constructor.

For all three existing opt-in, clear and withdrawal commands, current directory,
password credential and user authorization are fenced in the original Work.
Completed TOTP sources additionally require the exact confirmed enrollment and
account-wide factor generation through the existing MFA owner. The original
complete source session/family and named CSRF proof are then fenced before the
unchanged preference mutation, audit and lifecycle. Final database-time validity
is checked after required lifecycle writes. No source validity is renewed.

Use the normal public MFA native dependency containing the exact preference
consumer gate; an older gate fails closed. Never substitute an autocommit factor
reader or copy its SQL. No root API, table, SQL, migration, engine or second
policy/store/journal is introduced here. Existing exact replay and receipt-only
recovery acknowledge original commitment without reapplying withdrawn consent.

The dedicated native test reuses the existing password-origin TOTP reader
fixture; it proves selected protected preferences/current authority and rollback,
not public password comparison or completed public signin. Genuine HTTPS
password/TOTP last-method recording/read/clear composition is a separate
Reference consumer obligation.

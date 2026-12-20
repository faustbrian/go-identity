# Password/recovery-code cookie refresh

Select `ComposeStoresWithPasswordRecoverySessionRefresh(configuration, dependencies)`
instead of `ComposeStores` when the deployment supports refresh of genuine
completed password/recovery-code sessions. Configure the existing
`PasswordSignin.MFA`, `PasswordSignin.Recovery`, `Session` and
`HTTPSession.Refresh` owners with the same native store, policy, lookup and
cookie/synchronizer custody used at completion. Existing MFA and rotation
migrations remain required. Construction validates composition without IO.

This changes only the selected native executor behind the existing
`POST /v1/session/refresh` route. There is no new endpoint, proof, transaction,
command journal or lifecycle owner. Other additional refresh method selectors
must be off; ordinary `ComposeStores` and the TOTP/secondary-OTP profiles retain
their historical defaults.

The original session cookie and synchronizer remain required. Before the
original refresh interval the route returns `refresh_deferred` without effects.
Only a newly committed rotation delivers the successor cookie and version-bound
synchronizer cookie, preserving the original browser/persistent choice and
absolute expiry. The recovery code stays consumed and its set metadata stays
historical; current password, directory/policy, confirmed TOTP enrollment and
factor generation remain authoritative. Old session credentials, old
synchronizers and revoked/current-generation-mismatched sessions cannot refresh.

The [actual HTTPS consumer](session_refresh_password_recovery_integration_test.go)
uses real registration, enrollment and password/recovery completion before
refresh. It preserves the original one-minute interval, checks exact
native/audit/lifecycle effects and unchanged recovery/factor/sibling state,
then checks old-CSRF and real signout denial. A separate denied fixture advances
the actual factor's authoritative generation without restoring it; that fixture
proves current-generation admission, not execution of the separate
factor-management lifecycle API. Neither case reuses or fabricates a recovery
code. The [native profile proof](session_password_recovery_rotation_integration_test.go)
separately covers safe original-command recovery without credential redelivery.

These are bounded selected-profile acceptance checks, not whole-unit W2 or
release-qualification evidence.

# Opt-in managed CAPTCHA configuration

This Go-only operator composes the existing managed CAPTCHA site owner for a
reviewed pair of successive configuration changes, 1 to 2 and 2 to 3. It does
not change the default Reference graph, expose HTTP routes, enable or disable a
site, provision from traffic, invoke a verifier, or rotate provider credentials.

Supply the trusted site scope, immutable `Initial`, `Current` and `Next`
`risk.CaptchaEvidenceCustody` values, the same retained evidence keys, and the
existing authenticated service caller and Coordinator policies in
`ManagedCaptchaConfiguration`. Each adjacent pair must describe a real
configuration change under the same provider/site/profile/replay scope. The
shared middle custody cannot be replaced by a label or request-selected value.

Use the existing native migration runner with
`ManagedCaptchaConfigurationMigrationSource` and permanent, strictly ordered
site/configuration/provisioning/successor/validation allocations. For a new
Reference deployment use the named independent configuration namespace; for an
existing matching native prefix retain its original namespace and allocations.
Install the selected kernel, service-epoch, protected audit, canonical outbox,
and native site schema prerequisites first. Apply both successor migration
phases and confirm the native plan has no pending steps before serving the
selected operator. Upgrade all recovery readers before any site reaches
revision 3. A zero or unselected source cannot install anything. Do not log
provisioning SQL or its restricted keyed verifier identity.

`NewManagedCaptchaConfiguration(config, deps)` borrows the configured PostgreSQL
pool and composes the original native command executors with production audit
and canonical outbox contributors. It does not initialize schema or authority,
perform IO, or maintain a local current-revision record. Keep the two original
executors or recompose from the same immutable settings. First use
`controls.Initial.Prepare` and `Execute` for revision 1 to 2; then use
`controls.Successor.Prepare` and `Execute` for revision 2 to 3. Retain the
original command unchanged: only its corresponding executor may retry or
execute it. Either executor may read back a finished command's stored result
unchanged; recovery through the other executor never executes a pending one. Current authorization and the native retained command/effect history
remain authoritative for each operation. A premature, stale, denied or unknown
operation does not authorize another transition. Retained command success does
not itself establish current verifier authority.

## Serving the committed verifier

Set `ManagedSite` on the email or username signup, or the password, username,
phone, passkey or OTP signin CAPTCHA configuration to the same
`ManagedCaptchaConfiguration` the operator uses. `Site.Schema` must be
the profile's evidence `Schema`, and the profile's `Issuer` must be exactly the
`Initial`, `Current` or `Next` verifier. Native issuance and use then admit
that verifier only while the committed site revision names it.

A process serves one verifier. After `controls.Initial` commits, a process
serving `Initial` is refused; recompose with `Current` to serve again. After
`controls.Successor` commits, recompose with `Next`. Install the managed site
history in the evidence schema before serving. Select
`StoreConfiguration.CanonicalLifecycleOutboxHistory` as well: configuration
changes publish canonical lifecycle events. After the Reference migrations, run
`identityoutbox.CanonicalLifecycleMigrationSource` with the native runner on the
existing `identity_outbox` ledger, then the managed site history, and confirm
that the Reference migration plan has no pending steps. `Server.Readiness`
checks the Reference ledgers, including `identity_outbox` with the canonical
steps once this history is selected; without the selection the natively
extended ledger is incompatible. It does not check the managed site history,
which only its native runner owns, and `FeatureSet.Initialize` checks neither. Profiles that share an evidence
schema must all set `ManagedSite` or none; password reset, magic link and
anonymous signin CAPTCHA reject it.

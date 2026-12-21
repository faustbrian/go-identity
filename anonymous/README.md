# Anonymous identities

Experimental anonymous lifecycle policy and workflow ports. The matching native
adapter implements signin/recovery, authenticated self-deletion and existing-
password-account upgrade. HTTP/reference composition is explicitly opt-in;
full anonymous-platform qualification remains separate.

`SigninRequest` preserves the original pre-auth cookie, resolved remember policy
and opaque retry key. It accepts no selected account or clock. `SigninRecovery`
retains the original anonymous flow and actor without carrying a bearer; a
recovery request still requires original cookie possession. Validation checks
bounded structure only. Native primary owners must independently admit risk,
authorize recovery and atomically consume the flow with all creation effects.

`CaptchaSigninIssuer` is the opt-in port for CAPTCHA-protected signin. The
native implementation borrows the opaque provider response for the call and
binds its evidence to the same original browser flow, action and request.
A selected owner must not fall back to ordinary signin. `RecoverSignin`
retains the original proof-free outcome contract and does not repeat provider
verification or return credentials.

Policy is explicit: a normalized 1–64-codepoint display name, the reserved
`anonymous.invalid` non-contact namespace, absolute TTL from 15 minutes through
30 days in whole microseconds, and a selected disposal policy. Finer TTL precision
is rejected rather than silently changing the persisted expiry. There are no
implicit defaults in the core. The reference profile will explicitly choose
Guest and 24 hours.

Subject construction validates historical metadata only. It grants no browser
possession, current identity/session authority, risk allowance or upgrade proof.
Copies retain original creation/expiry and cannot revive a terminal state.
Current primary lifecycle checks, required legal-hold policy and the shared
identity/session transaction are mandatory before any workflow is enabled.

No store, goroutine, credential engine or session database is owned by these
values. Explicit record projection is sensitive; formatting and implicit
serialization are redacted/rejected. Do not log projected identifiers.

See the [module changelog](CHANGELOG.md) and [security policy](../SECURITY.md).

For collision-safe upgrade, select a distinct authenticated permanent target
and explicit `MergePlan.Conflicts`. The selected native/HTTP profile accepts
up to four distinct `KeepTarget` decisions: `profile.display_name`,
`identifier.email`, `identifier.phone` and `identifier.username`. Each preserves
the permanent account's existing data and credentials; no anonymous contact or
credential is adopted. The plan is canonical and retained with the original
command; duplicates, unsupported resources and transfer/merge decisions deny.
An empty plan and the original single display-name decision remain supported.
See the [consumer walkthrough](../reference/ANONYMOUS_COLLISIONS.md).

`Deleter.Delete` accepts only the original anonymous credential/CSRF, exact
lifecycle version, registered reason, trusted ingress and retry key. It accepts
no target user or permanent credential. Native composition derives the real
subject, fences retention/legal hold and commits kernel disposal, anonymous
terminal state and all session/family revocation with audit/outbox. Save the
result's original recovery query even when outcome is Unknown. Exact replay and
`RecoverDeletion` prove original bearer/CSRF possession for historical outcome
only; they never restore live authority or execute another deletion. A linked
permanent identity, foreign scope, changed intent or unavailable owner denies.

## Explicit committed-mapping hook

After saving both original command queries and possessions, select
`NewUpgradeNotifier(nativeUpgradeService, hook, maximumDuration)` and call
`NotifyUpgrade` with the original `UpgradeRecoveryRequest`. The notifier calls
the real owner's `RecoverUpgrade`, checks its exact two-command correlation and
only invokes the hook for a known committed final upgrade. The `UpgradeRecord`
comes from that authenticated result, not a separately supplied source or target.
No hook runs implicitly during issuance, upgrade or ordinary recovery.

The callback runs outside identity transactions and must durably apply its
application effect once per `(TenantID, CommandID)` in its own effect transaction.
That final-upgrade key and source/target mapping are unchanged on retry; concurrent
attempts can deliver the same record. There is no notifier-owned delivery ledger,
background worker, new transfer authority or exactly-once callback guarantee.

`UpgradeNotificationResult` contains no credential and separates `Outcome` from
`Notified`. Hook failure returns redacted `ErrUpgradeHook` while preserving the
committed outcome and mapping. Retry notification with original possession, not
the successful upgrade; a callback may have applied before returning an error.
Unknown, rollback, conflict, unavailable recovery and withdrawn disclosure
authority do not notify. Retain recovery keys and custody for the intended retry
lifetime. The callback must honor its bounded context and support concurrent calls.

See the compilable external-package
[consumer example](example_upgrade_notification_test.go).

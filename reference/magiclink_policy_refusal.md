# Retained MagicLink callback policy refusals

This opt-in Reference profile composes the native owner's authenticated
historical signup refusal. It changes no route or default: select native
`MagicLink.Consume` and the existing `HTTPMagicLink.Consume` independently.

Retain an original complete `magiclink/postgres.RequestConfig` before changing
the current request profile. For example, after that original graph has issued
prospective signup links:

```go
original := config.MagicLink.Request
current := *config.MagicLink
current.Request.ConfigurationID = "magic-signup-disabled-v2"
current.Request.Signup = nil
current.Request.Possession = nil
current.OriginalRequests = []magicpg.RequestConfig{original}
config.MagicLink = &current
```

`magicpg` is `github.com/faustbrian/go-identity/magiclink/postgres`. Supply the
same ordinary graph configuration and dependencies to `ComposeStores`; the
configuration alone does not construct an independent policy or credential
owner. `OriginalRequests` accepts at most sixteen profiles and requires the
current consumer. Leave original `Risk.Evaluation` and delivery owner/renderer
unset, just as for current requests. The graph supplies its existing counted
risk evaluator and encrypted delivery owner to every frozen native constructor.
The current authorization implementation/revision, deployment, primary,
session, issuer and audience must still agree. This selected profile does not
restore a historical authorization implementation or revision.

Keep the original immutable key/callback/browser inputs and borrowed resources
available for retained callbacks. The current issuer must independently retain
the original proof-verification keys and formats; this option does not install
keys into its resolver or extend any capability/browser lifetime. A separately
selected CAPTCHA profile remains the current graph's profile, not a way to
restore a different historical CAPTCHA verifier.

The native consumer selects only the exact authenticated original configuration.
A live prospective link can return `SignupDisabledError` only after current
callback/origin and result-access policy, original browser, committed journal
and complete signed/encrypted request scope are admitted. HTTP returns 403
`signup_disabled` without credentials. Unknown or foreign originals remain
denied. Retained profiles cannot issue requests, authorize old signup/risk
decisions, consume a use or issue a session. The installed signup migration
catalog remains selected byte-for-byte while a retained prospective profile
needs its registration/factor history; retaining history does not enable signup.

Current signin remains independently available. A restrictive fresh result from
the graph's actual counted evaluator returns native `RiskDeniedError` and HTTP
403 `risk_denied`, without a session, account creation or capability use. The
normal risk debit and protected decision audit remain real effects; this is not
a claim that denied risk evaluation writes nothing. Invalid, stale, unavailable
or unauthenticated custody is not inferred to be a risk decision. Contradictory
committed output and unknown/cancelled failures keep their owning classifications.

The selected integration test uses actual PostgreSQL, public registration,
original pre-auth and encrypted link delivery, a current graph handoff at the
same trusted HTTPS origin, and the same durable risk policy/key/namespace. Its
ordinary signup case retains the existing consuming regression journey. It is
not complete historical-expiry, MFA or release qualification.

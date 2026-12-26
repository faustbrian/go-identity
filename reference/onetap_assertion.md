# Provider-neutral One Tap direct assertions

Configure the existing strict generic `oauth.OIDCProvider` with one exact issuer,
client/audience, algorithm policy, trusted clock/skew and verification key set.
There are no named-provider defaults. The provider remains borrowed through graph
shutdown; its key set must honor bounded context. Direct assertion completion
calls no authorization, token, discovery or UserInfo endpoint.

Select the existing `OneTap` graph with `DirectAssertion: true`, its `Start` and
`Completion` configurations, then independently select `HTTPOneTap.EnableStart`
and `EnableCallback`. Do not combine this profile with `Redirect` or Google
hosted-domain policy. Existing Google-only constructors and default selection
remain unchanged. The graph supplies its original PostgreSQL/risk/session owners.

Obtain the signed browser-device cookie through the existing public pre-auth
flow. Start on `POST /v1/oauth/onetap-start` with one original idempotency key and
the explicit prompt/button and Remember choice. Retain the returned original
flow cookie, flow ID and nonce. The typed presentation choices load no script
and render no UI; this profile implements no provider-specific browser driver.

On `POST /v1/oauth/onetap-callback`, submit the exact original flow ID and the
direct signed ID token as `credential`, with the original flow/device cookies,
exact HTTPS Origin and one matching opaque `g_csrf_token` cookie/body value.
The legacy wire name is only double-submit CSRF custody. Client/provider/issuer,
nonce, redirect and email identity mappings cannot be selected by the request.

Native completion verifies the original issuer/client/nonce and browser scope,
then resolves only the exact existing tenant/provider/issuer/subject account.
Current credential/link epochs, policy, counted risk and known-empty factor
authority are fenced in the original protected Work. The same transaction
consumes the original browser and one-use grant, erases retained callback proof,
and creates its session with required audit/lifecycle effects. Remember is
unchanged. Only a fresh exact commit delivers session and synchronizer cookies;
historical/unknown outcomes cannot redeliver. Recovery is receipt-only.

The dedicated native PostgreSQL and verified-HTTPS Reference tests use a locally
signed generic issuer, real original browser/grant/session owners and current
factor authority. No external provider or browser is needed for this proof.
First-account creation, explicit linking and step-up continuation are separate
profiles, not implicit fallback. This slice does not claim complete One Tap W2,
named-provider interoperability or W3 qualification.

The separate [first-account signup profile](onetap_signup.md) is explicitly
selected with `OneTap.Signup`; it does not broaden this linked-account default.

The optional [registered connection-epoch profile](onetap_provider_disable.md)
fences Start and callback against provider disable and stale re-enable without
claiming lifecycle retirement or acknowledgement.

## Signed-in explicit link

Set `OneTap.Link` with a `ConfigurationID` and the graph session's
synchronizer `CSRFKeys` to let a password-signed-in user link a One Tap
identity to their own account. On the same two routes, the `X-CSRF-Token`
header selects link mode and requires the original session cookie; a session
cookie without it stays a sign-in. The callback answers
`{"status":"linked","commitOutcome":"committed","commandID":...}` and issues no
session; a retried callback within the flow's lifetime after a lost answer is
recovered from the original flow cookie. The deployment's authorization policy
must admit a signed-in user (`SubjectUser`) for `identity.oauth.onetap-start`
and `identity.oauth.onetap-callback` on the `identity.request-admission`
resource, their own `identity.user` resource and the `identity.anonymous-flow`
resource; without those grants every link start, callback and recovery is
Forbidden. Set `RetainLinkHistory` to keep the installed link grant step listed
after deselecting `Link`.

# One Tap prompt status consumer

The opt-in One Tap popup flow remains configured through `OneTapConfiguration`
and `HTTPOneTap`. Its browser consumer can classify moment-listener observations
using `oauth/onetap.ClassifyPromptNotification`. This adds no HTTP route or
server-side state change.

For the existing linked-account callback profile, enable `OneTapConfiguration`
with `Completion`, leave `Redirect` false, and enable both routes through
`HTTPOneTapConfiguration`. After the normal signed-device bootstrap, start with
one `Idempotency-Key` and the configured HTTPS `Origin`:

```json
{"prompt":{"context":"signin","cancelOnTapOutside":true}}
```

Use the fresh response's `clientId`, `nonce` and prompt options for GIS
initialization, and retain its original `flowId` for the separate credential
callback. Browser notifications below do not replace that callback or change its
cookie, expiry, retry or account policy. Never automatically repeat a Start
whose commit is unknown or whose response was lost.

```go
status, err := onetap.ClassifyPromptNotification(onetap.PromptNotification{
    Mode: onetap.PromptNotificationFedCM,
    Moment: onetap.PromptMomentDismissed,
    Reason: "credential_returned",
})
if err != nil {
    // Ignore the invalid UI observation, without logging its raw input.
    return
}
if status.Outcome == onetap.PromptCredentialReturned {
    // This is a UI signal, not successful authentication.
    // The separate credential callback still posts the original flowId,
    // credential and Google's double-submit proof to the configured callback.
}
```

`onetap_prompt_status_example_test.go` constructs the sign-in prompt and exercises
reasonless FedCM skip, application cancellation, restart and credential-returned
dismissal. Its denial example rejects an incompatible FedCM display observation
with an empty status and stable `invalid_input` error.
The native callback remains the sole owner of token verification, browser flow
and one-use admission, account authority and session issuance. A forged, delayed,
missing or reordered UI signal cannot replace or cancel that authority.

For FedCM, pass no detailed skip reason and do not infer a display failure from
missing notifications. For legacy GIS, map its display predicates to the distinct
displayed/not-displayed moments and preserve its documented reason. Neither mode
may turn a dismissal into a verified session or automatically continue to another
identity provider. See the [module notification contract](../oauth/onetap/README.md#typed-prompt-notifications).

Signup and explicit account linking are not enabled by this seam. They need a
distinct authoritative native path: the existing One Tap transaction is anonymous
session issuance for an already-linked Google issuer/subject, not permission to
create an account or attach one by matching email. Prompt wording cannot grant it.
This walkthrough does not claim live Google/FedCM browser interoperability.

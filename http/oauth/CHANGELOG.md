# Changelog

## Unreleased

- The One Tap start and callback guards and the shared sign-in callback
  guard also hook `FlushError`. Behind a writer with `FlushError` but no
  `http.Flusher`, a flush through `http.ResponseController` skipped their
  commit decision and header custody.
- The proxy forward callback answers a request that ends while its
  callback is being decoded with 503 `unavailable`, not 400
  `invalid_request`, so a client never treats a cancelled request as
  malformed.

- Add `FormPostCallbackConfig.Link` and `Config.FormPostLink` for explicit
  account links of a form_post provider. A form_post link-start sets the
  transaction's correlation in the path-scoped frontchannel cookie. The
  form-post callback dispatches on the stored transaction: a link is
  attributed by its own correlation after provider/IP admission, sealed,
  and answered with a 303 to `GET /v1/oauth/callback` carrying the result
  only in the `__Secure-identity_oauth_link_result` cookie (Secure,
  HttpOnly, SameSite=Lax, Path=/v1/oauth/callback, Max-Age 60). That GET,
  with no query, completes the link with the session cookie and clears the
  result cookie on every response. Both responses send
  `Referrer-Policy: no-referrer`. `FormPostCallbackConfig.Complete` may be
  nil when Link is set. NewFeature refuses an incomplete form_post link
  composition.

- Add `SigninCallbackConfig.MFAHandoff`, `FormPostCallbackConfig.MFAHandoff`,
  `MFAHandoffCookie` and `MFAHandoffPath`. With MFAHandoff, the redirect and
  form-post callbacks answer an enrolled user's OAuth MFA challenge with a
  303 to the original callback carrying `status=mfa_required`,
  `challengeID`, `challengeMethods` and `challengeExpiresAt`, and put the
  one-time bearer only in the `__Secure-identity_mfa_handoff` cookie
  (Secure, HttpOnly, SameSite=Lax, Path=/v1/mfa, Max-Age at most the
  challenge expiry). A replayed challenge redirects without the cookie.

- Add `PopupCompleteConfig.MFA`. With it, popup complete answers an
  enrolled user's OAuth MFA challenge like signin-token: 200
  `mfa_required` naming the continuation, with the one-time bearer only
  in `X-MFA-Token`, completed through the oauth http/mfa arms. Without it a
  challenge result is refused as unavailable. The popup-complete wire
  documents the second 200 shape when selected.

- signin-token advertises `recovery-code` beside `totp` in
  `challengeMethods` (at most two, documented in the schema), since an
  OAuth continuation can now be completed with a recovery code through
  POST /v1/mfa/recovery-use with `X-MFA-Variant: oauth`.

- Add SigninTokenConfig.MFA: a signin-token for a user with enrolled factors
  answers 200 {status:"mfa_required"} with the continuation's challengeID,
  challengeMethods (only methods with an OAuth completion route, now TOTP
  and recovery codes; any other is refused as unavailable) and
  challengeExpiresAt. Only the exact fresh commit
  reveals its bearer, once, as X-MFA-Token; a replay names the same
  continuation without it, and nothing sets a cookie. Without MFA such an
  outcome is refused as unavailable.

- **Client-visible contract change:** provider access token, OIDC logout
  start and completion, and account unlink answer an original outcome
  that is not known yet with 202 `{"error":"unknown","commandID":...}`,
  instead of 503, like provider refresh. Access token also answers a
  command that is still running with 202 `in_progress` (with
  `Retry-After`), instead of 409. Repeat the same request; 503 now means
  only an outage with no known outcome.

- **Client-visible contract change:** provider refresh
  (`/v1/account/refresh-token`) answers an original outcome that is not
  known yet with 202 `{"error":"unknown","commandID":...}`, instead of
  503. Repeat the same account and version; it never starts a second
  exchange. 503 now means only an outage with no known outcome. Access
  token, logout and account unlink are unchanged.

- `OneTapAssertionCallbackConfig.RecoverLink` now takes the callback input
  and is bound to the original flow cookie, because a committed link ends the
  session that started it; a retried callback within the flow's lifetime
  still answers linked.
- Add the One Tap signed-in explicit link mode on the existing routes:
  `OneTapStartConfig.StartLink` with `SessionCookie`, and
  `OneTapAssertionCallbackConfig.Link` with `RecoverLink` and
  `OneTapLinkHTTPResult`. The `X-CSRF-Token` header selects link mode, which
  then requires the session cookie or is refused; a session cookie alone is
  ignored. The callback reports a committed link as 200 `linked`, including
  on a retry after a lost answer, and in-progress or unknown as 202, and never
  sets a session, CSRF or flow cookie. Without the header both routes are
  unchanged.
- Judge the session a social OAuth or One Tap callback delivers, and its
  session-issue proof, at `Session.DeadlineInstant` on this host's clock, and
  the access-token handler's session freshness with `Session.LifetimeAcross`:
  the callback stamps them on database time, which may lead this host by up
  to `identity.MaximumStampLead`. Requires the session release with
  `LifetimeAcross`.

- `POST /v1/oauth/onetap-start` (prompt, popup and redirect button) answers a
  native start that is in progress or whose outcome is unknown with 202
  `{"commitOutcome": "in_progress"|"unknown", "commandID": ...}` instead of a
  generic 503, with `Retry-After` from the new
  `OneTapStartHTTPResult.RetryAfter` / `OneTapRedirectStartHTTPResult.RetryAfter`
  for an in-progress command. It still releases no browser state; replaying the
  same Idempotency-Key is the recovery route.

- Add `POST /v1/oauth/callback/form-post` (`NewFormPostCallbackHandler`,
  `FeatureConfig.FormPostCallback`) for a form_post provider: exact provider
  Origin, bounded `application/x-www-form-urlencoded`, the transaction's
  one-use correlation only from the path-scoped SameSite=None frontchannel
  cookie (never the flow bearer, which is refused there), and no
  Idempotency-Key, header CSRF or query. A fresh commit redirects 303
  with the session and synchronizer cookies; a denial redirects to the error
  callback; the frontchannel cookie is cleared on every delivered outcome.
  A form_post signin-start issues that cookie from the native start's
  correlation, bounded by the transaction and five minutes. A native start
  projection without a canonical correlation is a 503 after the native
  commit: nothing is delivered and the stored transaction expires unused.
  Start and callback must be composed together, and the
  provider's authorization endpoint must share its issuer's origin. A
  provider page that sends `Origin: null` cannot complete form_post.

- Add popup signin. `SigninStartConfig.PopupMode` accepts
  `"mode":"popup"` with the opener's `popupCommitment` and returns the popup
  redirect with its result `channel`. `SigninCallbackConfig.Popup` answers a
  popup transaction's callback with a bounded no-store HTML page, without
  cookies, redirect or exchange, whose single CSP-hashed script posts the
  channel and the sealed result (or only `"denied"`) to the opener at exactly
  the configured origin, or only when there is no opener or `postMessage`
  threw on a same-origin BroadcastChannel, then closes. Openers must check
  `event.origin` and `event.source`.
  `FeatureConfig.PopupComplete` mounts `POST /v1/oauth/popup-complete`
  (`NewPopupCompleteHandler`): exact Origin, the original flow and device
  cookies and `{channel, result, acknowledgement}`, with Idempotency-Key and
  header CSRF refused. A fresh commit returns 200 `{"status":"signed_in"}`
  with the session and synchronizer cookies; a closed transaction or a
  historical result is 409 `replayed`. An account the redirect callback
  refuses, such as an MFA-enrolled user, is 403 then 409; admission is the
  provider/IP budget only; the sealed result lives as long as its
  transaction. Popup start, callback and completion must be composed
  together over one provider, origin and browser custody.

- Breaking: signin-token requires exactly one Idempotency-Key, per the v1
  catalog, and answers 400 `invalid_request` without one. The
  same key and token replay a committed signin as 200
  `{"status":"signed_in","replayed":true}` without cookies; another key or
  token for a consumed transaction is 409 `replayed`.

- Link-start's wire documents `"mode":"token"` and its state and nonce
  response, and an explicit `"mode":null` is refused like any other value.

- Add opt-in direct-token account linking: `Config.LinkTokenMode` accepts a
  link-start `"mode":"token"` returning the transaction's state and nonce, and
  `FeatureConfig.LinkToken` mounts `POST /v1/account/link-token` for the
  signed-in platform client's ID token with exact Origin, the session cookie
  and its X-CSRF-Token. A consumed transaction is 409 `replayed`.

- Add `NewLogoutFeature` for `POST /v1/oauth/logout-start` and
  `GET /v1/oauth/logout-complete`. Start passes the cookie, synchronizer and
  key to the owner, returns `provider_redirect` or `local_only` and clears
  the session cookie. Both routes key their IP budget by route, not by the
  client-selected provider. Completion then applies the owner's transaction
  budget and answers 303 only to a final page in the
  transport's own allowlist, or 200 with `provider_complete`,
  `provider_error` or `timeout` and no provider text; an unknown commit is a
  503 with `commandID` and a conflicting completion a 409. Construction refuses
  an owner whose final-page allowlist the transport allowlist lacks.

- signin-token answers a consumed transaction with 409 `replayed`, pairs only
  with a token-mode signin-start of the same provider profile, origin, flow
  and device policy and callbacks, and reads the ID token into owned bytes
  without escapes.

- Add opt-in direct-token signin: `SigninStartConfig.TokenMode` accepts
  `"mode":"token"` and returns the transaction's state and nonce, and
  `FeatureConfig.SigninToken` mounts `POST /v1/oauth/signin-token` for a
  platform client's provider ID token with exact Origin, the original flow and
  device cookies, and fresh-commit-only session and CSRF cookie delivery.

- Sign-in start maps the owner's `identity.ProofDeniedError` to 403 `denied`,
  like `identity.ForbiddenError`, instead of 503.

- Map an owner's `identity.ProofDeniedError` to 403 `denied`, like
  `identity.ForbiddenError`, instead of 503.

- Explicitly expose generic direct-assertion One Tap callbacks with original
  HTTPS browser/device/CSRF admission and fresh-commit-only credential delivery.
  The existing Google-only constructor and wire remain unchanged.

- Explicitly select strict generic OAuth2 code/query/S256 UserInfo transport
  for linking and existing-account signin. Keep OIDC defaults unchanged and
  reject issuer injection without inferring a vendor token policy.

- Opt in to stored access-token disclosure over HTTPS. Require original
  cookie/CSRF, one request key and one shared provider admission; return
  an access-only, no-store response.

- A separately selected revocation owner lets an unlink request explicitly
  schedule provider revocation. The original response reports pending, not
  provider acknowledgement. The local-only profile is unchanged.

- Opt in to local social-account unlink over HTTPS with the current cookie,
  session synchronizer, exact request key, and stored password proof locator.
  The selected profile does not call the remote provider.

- Opt in to an HTTPS read of an owned provider account's mapped subject
  and current stored token version. The route returns no credentials and
  does not call the provider.

- Opt in to stored provider-token refresh over HTTPS. The original account
  and expected token version identify the attempt; responses contain only
  committed metadata or the original uncertain command reference.

- Add an independently selected, current-cookie HTTPS read of linked account
  IDs, providers and versions. The native policy determines which accounts
  are visible. No provider credentials or session mutations are exposed.

- Adopt authentication v3 proof and assurance values while retaining v2 bearer
  credentials. OAuth callbacks, selected routes, wire responses, original proof
  age, replay and credential-delivery policy remain unchanged.

- Add opt-in production OAuth proxy query callback and exact preview browser
  landing/completion. An encrypted fragment is cleared before same-origin
  completion, which only delivers cookies for a fresh acknowledged preview
  session. Production never sets cookies or forwards provider tokens.

- Add an explicit Google One Tap redirect-button Start and HTML form callback.
  Document the selected wire profile, preserve the original path-bound flow
  and Google double-submit proofs, and grant no cross-origin script access.

- Add independently selected Google One Tap popup Start and credential
  callback routes. Keep cookie delivery tied to the fresh native outcome,
  preserve exact origin and browser custody, and expose no UI or redirect.

- Add independently opt-in provider-list public denial localization through the
  typed `identity/i18n` registry/resolver. Bounded public language negotiation
  adds only safe JSON messages and truthful language metadata; machine codes,
  status, retry policy, successful pages and the disabled profile are unchanged.

- Add independently opt-in public `GET /v1/oauth/provider-list` backed by the
  native immutable configured-provider catalog. Required bounded pagination
  returns only safe IDs, display names and selected modes, with shared safe-rate
  admission and no session, CSRF, retry key, cookie issuance or protocol work.
  Unselected discovery exposes neither a route nor capability metadata.

- Select existing-account signin-start independently and route shared query
  callbacks by native stored intent rather than ambient cookies. Original
  preauth/device custody and provider budgets remain mandatory. Only new committed
  signin delivers session and browser-readable CSRF cookies; linking is unchanged.
  Unselected routes and their capability metadata remain absent.

- Add opt-in configured OIDC account-link initiation and query callback handlers
  using native state/session authority, shared provider rate policy and bounded
  callback custody. Full social OAuth qualification remains in progress.

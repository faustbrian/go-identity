# Changelog

## Unreleased

- Add `MaxFormPostLinkResultBytes` (3755). `FormPostLinkCompleteRequest`
  refuses a longer result, and `FormPostLink.SealFormPostLinkResult` must
  refuse a form whose result would exceed it before recording the receipt,
  so the result fits the single cookie that carries it.

- `FormPostLink` gains `FormPostLinkCallbackRateSource`, so the transport
  charges the unauthenticated cross-site form_post link POST to the
  provider and transaction budgets before sealing, as it does for form_post
  signin.

- Form_post account linking (v1 requires it for the Apple profile). Add
  `LinkStartResult.FormPostCorrelation`, `FormPostLinkCompleteRequest`,
  `CallbackRequest.ValidateFormPostLink` and the `FormPostLink` interface:
  the form-post callback seals the provider response after proving the
  link transaction's one-use correlation, and the ordinary callback
  completes the link with the signed-in session from that sealed result.

- `NewAccessTokenResult` refuses an expiry whose UTC year falls outside
  1 through 9999. Such an expiry, inside year 9999 only in its own zone,
  was accepted and held as year 10000, which the access token response
  then failed to encode.

- Proxy OIDC evidence refuses a binding whose UTC issue or expiry year
  falls outside 1 through 9999. Such a lifetime, inside year 9999 only in
  its own zone, passed validation and then failed to encode.

- `OIDCProvider.ReauthenticationExchange` judges its window at
  `identity.DeadlineInstant(now, startedAt)` and accepts a provider auth_time
  up to `identity.MaximumStampLead` before `startedAt`, which is database
  time; an earlier auth_time is still refused, and an auth_time after the
  trusted clock is still refused.

- Judge a proxy OIDC evidence binding, which the production database clock
  issues, at `identity.DeadlineInstant` when sealing and opening: an issue
  time up to `identity.MaximumStampLead` ahead of this host's clock is
  admitted, one further ahead is refused. Requires the go-identity release
  with `DeadlineInstant`.

- Add `SigninMFAChallenge` and `SigninCallbackResult.MFA`: the outcome of a
  signin whose verified user has enrolled factors, with no session. It
  carries the continuation ID, the selectable methods, its expiry, the
  original callback and the child bearer on the new commit only.

- Add `FormPostCallbackRequest`, a form_post callback with the
  transaction's `Correlation` from the frontchannel cookie and no device,
  and the `FormPostSignin` owner contract. A form_post
  `SigninStartResult` carries `FormPostCorrelation`, a 32-byte secret bound
  to that one transaction, so the multi-use flow bearer never travels in
  the cross-site cookie. `FormPostCallbackRequest` is the only carrier of a
  form_post callback:
  `SigninCallbackRequest.Validate` and `CallbackRequest.Validate` refuse one.
  OAuth2 profile validation refuses `ResponseIssuerUnadvertised`.

- Add the OAuth 2.0 Form Post Response Mode for generic OIDC providers.
  `OIDCConfig.ResponseMode` selects `"form_post"` (the default stays
  `"query"`; Google Accounts stays query-only), and authorization requests
  carry it. `ParseFormPostCallback` accepts exactly one closed variant:
  success with code, id_token, state and the RFC 9207 iss, or error with
  error, state and iss. Cross-variant members are refused and others, such
  as Apple's first-login `user`, are bounded and discarded.
  `ProviderProfile.ValidateFormPostCallback`, `Callback.FormPost` and
  `Callback.UseFormPostIDToken` expose the profile and custody.
  `OIDCProvider.VerifyFormPostIDToken` proves the front-channel ID token
  before exchange: issuer, signature, single audience equal to the client
  ID, azp when present, the transaction nonce, time, subject, and a required
  c_hash binding it to the callback's code, derived from the token's own
  ES256 or RS256 algorithm; the callback must have been parsed under this
  provider's profile. Unproven tokens are `InvalidProof`; outages stay
  `Unavailable`. `OIDCConfig.ResponseIssuerUnadvertised` (and the profile's
  `ResponseIssuerUnadvertised`), explicit configuration for a form_post
  provider whose metadata does not advertise RFC 9207, such as Apple,
  admits a form_post response without iss: a denial, or a success whose
  front-channel ID token proves the issuer. A present iss must still match.

- Add `PopupAcknowledgement.Destroy`, which zeroes one copy of the secret,
  and document that openers must draw the secret from a CSPRNG such as
  `crypto.getRandomValues`.

- Add the popup signin contracts: `SigninStartRequest.Popup`, the opener's
  `PopupCommitment` that selects popup delivery and excludes `TokenMode`;
  `SigninStartResult.Channel`; `PopupAcknowledgement`, the opener-held secret
  whose SHA-256 is that commitment; `PopupChannel`; the sealed
  `EncryptedIdentityResult`; `PopupCallbackRequest`, `PopupCallbackResult`,
  `PopupCompleteRequest`, `PopupReplayedError` and the `PopupSignin` owner.
  `CallbackRateContext.Popup` routes a popup transaction's callback.

- Breaking: `SigninTokenRequest` requires an `IdempotencyKey`, per the v1
  catalog; a request without one fails validation. The same key and token
  replay the original outcome; another key or token for a consumed
  transaction is `SigninTokenReplayedError`.

- `VerifyTokenCredential` reports a closed or unready provider as
  `Unavailable`, a retryable outage, instead of `InvalidInput`.

- Add the direct-token account-link contracts: `LinkStartRequest.TokenMode`,
  the `State` and `Nonce` a token-mode link start returns, `LinkTokenRequest`,
  `LinkTokenCompleter` and `LinkTokenReplayedError`. `CallbackRequest` now
  accepts exactly one of success, denial or the token variant; only the native
  link-token owner completes the token variant.

- Document that a `SigningKeySet` wraps `ErrKeySetUnavailable` only when it
  cannot obtain its keys, never for an unknown kid or a failed signature.

- `VerifyTokenCredential` reports a key-set outage as `Unavailable`, a
  retryable outage, instead of `InvalidProof`: a `SigningKeySet` signals it by
  wrapping `ErrKeySetUnavailable`, and an authentication `FailureUnavailable`
  or a per-call validator construction failure map the same way.

- Add `SigninTokenReplayedError`, the definite signin-token outcome for a
  consumed transaction, and document that token-mode starts keep their
  callbacks.

- Add the direct-token signin contracts: `SigninStartRequest.TokenMode`, the
  `State` and `Nonce` that a token-mode start returns, `NewTokenCallback` for
  the state-only callback variant, `SigninTokenRequest`, and
  `TokenCredentialVerifier` with `OIDCProvider.AcceptsTokenCredentials`.
  `SigninCallbackRequest` accepts exactly one of success, denial or token, and
  the account-link `CallbackRequest` refuses the token variant.

- Add the RP-Initiated Logout profile: `OIDCConfig.EndSessionEndpoint` and
  an exact `PostLogoutRedirectURIs` allowlist (at most 8, HTTPS), carried by
  `ProviderProfile` and omitted when absent so existing profile bytes are
  unchanged. `OIDCLogout` renders the end-session redirect with `client_id`,
  `state` and an allowlisted `post_logout_redirect_uri`; any other redirect is
  `InvalidInput`, and a profile without an endpoint is `Refused` (local-only).
  No `id_token_hint` is sent; providers that require it reject the logout.
  Rollout: enabling logout on an existing provider changes its profile and
  digest, so in-flight sign-in start transactions bound to the old profile
  fail closed. Bump `OIDCConfig.Version` when enabling it.

- Add `OIDCConfig.PlatformAudiences` and `OIDCProvider.VerifyTokenCredential`
  for generic OIDC sign-in with a directly presented ID token. It requires an
  allowlisted platform audience, the transaction nonce and an issue time no
  earlier than the transaction start, on top of the provider's strict issuer,
  pinned-algorithm and time checks. Google Accounts stays on its own verifier.

- Add explicitly selected shared OAuth2 identity-endpoint role-snapshot
  extraction with immutable neutral response evidence, strict positive integer
  timestamps and original resource/snapshot cutoffs. Preserve ordinary profile
  bytes, issuer/authentication times and distinct-route providers unchanged.

- Add explicit shared OAuth2 refresh-token custody and honor the original Basic
  method for refresh/revocation with encoded header-only credentials. Ordinary
  Post-only custody, existing transport, closed outcomes and no-retry behavior
  remain unchanged.

- Add explicit generic OIDC direct signed-assertion validation with original
  nonce, strict issuer/client/time/signature checks and no exchange or token
  custody. Existing Google-only credential validation remains unchanged.

- Authenticate the selected production global-authority ID and original epoch
  in proxy OIDC evidence, retaining legacy envelope contexts when unselected.

- Support explicit client-secret Basic in the generic shared-redirect enterprise
  OAuth2 profile, using form-escaped header credentials with no form duplication
  or fallback. Distinct-route/social profiles remain Post-only.

- Add explicit stored-only access-token request validation and access-only owned
  result custody with canonical detached scopes, required trusted-clock expiry
  checks, redacted diagnostics and alias-safe destruction. Native ownership,
  durable same-generation retry and HTTP disclosure remain separate owners.

- Expose standalone validation of trusted configured OIDC authorization
  options through the existing closed prompt/login-hint policy and redacted
  typed errors. Preserve renderer validation order, context causes and URL bytes.

- Add opt-in trusted configured `prompt` and `login_hint` for static OIDC
  authorization, reusing the existing fixed HTTPS/code/query/state/nonce/S256
  request and configured scopes. Bound and redact hints; reject unsupported or
  conflicting prompts. Preserve ordinary authorization and zero-option URL bytes.

- Add opt-in strict OIDC reauthentication authorization with fixed `max_age=0`
  and evidence-only one-code exchange requiring explicit signed fresh
  `auth_time`, original deadline and signed expiry. Destroy received tokens;
  preserve ordinary provider methods and original refusal/unknown outcomes.

- Add a separate native Apple ID-token verifier with fixed Apple issuer and
  RS256, strict configured client/authorized-party, nonce and time verification,
  borrowed-token clearing and opaque client-bound identity evidence capped by
  the original signed expiry. No code exchange, scopes, account/session trust,
  browser profile, catalog or HTTP selection is added.

- Allow explicit refresh selection for the closed Discord OAuth2 application
  profile. Require reported identify scope, positive bounded bearer expiry and
  a valid distinct refresh successor; incomplete responses remain unknown with
  no presumed predecessor retention. Generic, shared-issuer and GitHub behavior
  remains unchanged; no provider-token lifetime or invalidation is inferred.

- Add a closed Discord OAuth2 profile policy for identify-only sign-in with
  an exact issuer-tagged callback and canonical string Snowflake subject.
  Other OAuth2 callback and subject rules remain unchanged.

- Authenticate the live provider epoch in a separate v2 proxy evidence context
  without changing legacy zero-epoch handoffs.

- Accept exact case-sensitive native tenant identifiers in sealed OIDC proxy
  evidence, preserving the original tenant bytes in authenticated bindings.

- Add an opt-in identity-only OIDC proxy exchange boundary. Dispose parsed
  refresh tokens through one configured same-origin RFC7009 request before
  accepting verified identity, including cleanup on proof rejection. Preserve
  unknown disposal for reconciliation without exposing or persisting tokens;
  ordinary OIDC exchange and OAuth2 revocation remain unchanged.

- Add authenticated handoff of minimal OIDC code-exchange evidence to an exact
  preview recipient. Bind the original exchange client, transaction, signed
  times, Remember policy and rotating keys without forwarding tokens or claims.

- Add an opt-in exact canonical Google hosted-domain constraint for direct
  credentials. Require the signed `hd` string after existing strict Google
  validation, reuse bounded selected-claim projection and reject missing,
  malformed or mismatching claims without inferring authority from email.
  Default direct verification, code flow and identity shape stay unchanged.

- Add direct bounded Google ID-token credential verification on explicitly
  selected Google providers, reusing strict signature/issuer/client/nonce/time
  validation and opaque identity evidence without token exchange or custody.
  Reject companion hashes when their original token/code is unavailable;
  preserve authentication-time presence and signed evidence lifetime. Browser
  CSRF/origin, one-use initiation and local account/session authority remain
  separate; this does not complete One Tap.

- Allow callers to request the exact scopes bound to a stored OAuth2 refresh
  token explicitly. Existing refresh calls still omit scope on the wire.

- Add an explicitly selected shared-issuer OAuth2 refresh adapter, including
  string-subject profiles, using the existing scoped refresh engine and exact
  original profile/token custody. Preserve original grant scopes and explicit
  rotation evidence without UserInfo, identity, storage or retry authority;
  ordinary refresh selection and provider policies remain unchanged.

- Add explicitly configured RFC7009 refresh-token revocation for ordinary and
  shared-issuer OAuth2 profiles. Borrow existing original-token custody and
  provider credentials for one bounded same-origin HTTPS POST; distinguish
  HTTP200 acknowledgement from coherent refusal and unknown outcomes without
  retrying, following redirects or inferring related-token/session effects.
  Native admission, storage and recovery remain separate.

- Add pure static OIDC authorization rendering from normalized secret-free
  profile facts and original state, nonce and S256 challenge, without opening
  credentials, consulting keys or starting a provider. Existing provider and
  Google instance validation, lifecycle and authorization URLs remain unchanged.

- Add pure shared-redirect OAuth2 authorization rendering from validated
  secret-free profile facts and original state/S256 challenge, without opening
  credentials or starting a provider. Existing instance lifecycle checks and
  distinct-route social behavior remain unchanged.

- Add a separate shared-redirect OAuth2 token and HTTPS identity-resource
  client. It checks issuer-parsed custody, exact profile, original state and
  S256 challenge before exchange; retains bounded string or integer subject
  evidence and optional scalar observations without inventing an ID token.
  Distinct-route social providers and native reservation ownership are unchanged.

- Add separately selected shared-redirect OAuth2 code/query/S256 callback
  parsing with exact trusted-route and decoded RFC 9207 issuer binding on
  success and denial. Reuse bounded code/state custody and destruction without
  inventing OIDC proof, distinct-route UserInfo facts or exchange authority;
  existing OIDC and social OAuth2 callback selections remain unchanged.

- Add opt-in bounded projection of selected verified OIDC ID-token claims.
  Preserve absent, null, string and boolean values after full token validation;
  default providers and refusal/unknown handling are unchanged. The result
  grants no identity mapping or authorization policy.

- Add a separately selected ordinary OAuth2 HTTPS token-endpoint refresh adapter
  with original persisted-profile and actual-grant scope binding, redacted token
  custody, explicit rotation or retain-original outcomes, and definitive grant
  rejection versus refusal/unknown classification. Existing provider defaults and
  public shapes are unchanged; no UserInfo, retry, storage, identity or session
  authority is added.

- Add explicit closed GitHub OAuth-app token/resource policy without changing
  existing public config/profile shapes or strict zero defaults. Bind fixed
  cross-origin UserInfo, comma reported scopes and honestly absent token expiry;
  original identity evidence remains bounded independently of token lifetime.
  Add a policy-bound distinct-route callback parser; no refresh flow is added.

- Add an explicit OAuth2 code/query/S256 and bearer-UserInfo variant with
  separate immutable protocol facts and distinct registered redirect-URI mix-up
  defense. Preserve strict OIDC callbacks and public ProviderProfile shape;
  OAuth2 observations do not invent ID-token or provider authentication claims.

- Accept Google's two documented identity-scope URI spellings only under
  explicit Google Accounts selection and only for equivalent requested scopes.
  Collapse equivalent spellings without expanding grants; preserve generic
  strictness, exact request configuration and original token bytes.

- Add explicit `NewGoogleAccountsProvider` selection for Google's canonical and
  documented legacy signed ID-token issuers, projecting one canonical account
  issuer and unchanged subject after full validation. Bind the selection in an
  omitted-false provider profile; generic constructors, strict callback query
  issuers and existing profile bytes remain unchanged. No implicit signup,
  catalog, One Tap or live-provider interoperability is added.

- Support explicitly configured `client_secret_post` for HTTPS OIDC code
  exchange. Keep credentials in the token form only, bind the chosen method
  into callback configuration and preserve existing public/Basic behavior.
  There is no automatic credential-channel fallback.

- Add distinct existing-account callback input with original preauth-cookie
  custody and trusted browser attribution. Callback shape does not select a
  local user, infer Remember policy, or grant exchange/session authority.

- Add distinct existing-account signin initiation input and result contracts.
  Bind original preauth browser custody, resolved Remember policy and configured
  service/flow scope without treating them as authentication. Native initiation,
  callback/session composition and full social-login acceptance remain required;
  explicit-self linking and its callback input are unchanged.

- Add a typed terminal provider-error redirect outcome with no identity or
  session projection. Only the exact committed state-consumption receipt and
  original validated application error callback can produce it.

- Expose pure query-callback profile validation so transport construction can
  reject unsupported configuration without parsing synthetic provider input.

- Add typed committed linked-account/allowlisted-redirect outcomes and redacted
  original callback-rate attribution. Callback actors are resolved natively from
  state and original browser custody, not selected by transport or a new session
  lookup. Linking preserves remember policy and does not issue a session.

- Add typed explicit-self link initiation and parsed callback requests with
  exact allowlisted callbacks, explicit scope selection, canonical original
  browser/caller checks and refused diagnostic serialization. These structural
  requests are not session, state-consumption or account-link authority.

- Preserve defensive parse-time provider/configuration provenance on successful
  and denied query callbacks through `Profile()`, and expose the selected
  query-only `Callback` alias. Native flow/configuration matching and state
  admission remain independent requirements; provenance is not authentication.

- Add bounded query callback parsing with required exact RFC 9207 issuer binding,
  duplicate/conflicting response rejection, original code/state custody and a
  separate provider-denial state lookup. Parsing does not authenticate state,
  reserve a transaction or authorize exchange; native lifetime and one-use
  checks remain required. Provider error text is deliberately not exposed.

- Add a bounded generic HTTPS OIDC authorization-code/query/S256 protocol client
  with exact configuration, strict existing ID-token validation, explicit
  refusal/invalid-proof/unknown outcomes and opaque token/verifier custody.
  Native state reservation, provider linking, persistence and sessions remain
  required separate composition; this does not deliver a complete signin flow.

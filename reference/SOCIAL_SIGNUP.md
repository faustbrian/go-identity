# Explicit generic OIDC first-account profile

Leave `SocialOAuth.Signin.Signup` nil for existing-account sign-in. To select
first-account creation explicitly, provide `SocialOAuthSignupConfiguration`
there and enable the existing `HTTPSocialOAuth.SigninStart` and `Callback`
selections. This profile replaces existing-account sign-in for that configured
mount; it does not fall back between creation and sign-in.

Use the sole `*oauth.OIDCProvider` from `SocialOAuth.Providers`, constructed
with `oauth.NewOIDCProviderWithClaims` selecting `email` and `email_verified`.
The graph derives the real email parser, comparison profile and retained
identifier-retirement keys from `PasswordSignup.Native`. Set `PolicyVersion`
to the application's explicit signup policy revision. Do not select proxy
preview with this first-account profile.

Apply the selected Reference migrations before serving requests. They retain
the existing directory/session histories, add identifier normalization and
retired-provider-subject uniqueness when absent, and expand MFA initialization
provenance in two forward-only steps. Existing users are never assumed to have
no factors.

The browser journey uses the existing endpoints:

1. POST `/v1/session/preauth-issue` with `method: "oauth"` and the desired
   `remember` choice.
2. POST `/v1/oauth/signin-start` with the returned `flowID`, provider, allowed
   callback/errorCallback, scopes, matching remember choice and
   `signupDisabled: true`. That legacy transport field still prevents implicit
   signup; only the explicitly selected native owner grants creation.
3. Navigate to the returned authorization URL. The provider returns to
   `/v1/oauth/callback`. The original state, browser and risk admission are
   required before exchanging the code.
4. On success, `/v1/session/get` resolves the newly created user through the
   common durable session authority. The callback commits user, verified email,
   provider account/credential, known-empty factor authority, authorization
   epoch and session in the original Kernel transaction. Retrying the committed
   callback cannot disclose another bearer or CSRF token.

Unverified/missing email, occupied or retired mailbox/provider subjects and
failed current authority checks deny creation. Mailbox equality never selects
or links an existing user. Incumbent sign-in remains available by selecting
the ordinary profile instead; this initial slice does not add an automatic
sign-in-or-sign-up dispatcher or enroll another factor.

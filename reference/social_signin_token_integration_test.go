//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// referencePlatformAudience is the configured platform client ID that
// direct-token signin accepts for the controlled generic OIDC provider.
const referencePlatformAudience = "reference-platform-client"

func TestReferencePostgresConfiguredOIDCSigninTokenHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSigninToken: true}, true)
}

func TestReferencePostgresConfiguredOIDCSigninTokenAccountRefusalsHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSigninToken: true, socialOIDCSigninTokenAccountRefusals: true}, true)
}

func TestReferenceSigninTokenOptInRefusals(t *testing.T) {
	for _, reject := range []string{"no-start", "signup", "no-audience"} {
		t.Run(reject, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSigninToken: true, socialOIDCSigninTokenReject: reject}, true)
		})
	}
}

// tokenlessProvider hides the token verifier, as a provider configured
// without platform audiences or without direct-token support would.
type tokenlessProvider struct{ oauth.Provider }

// rejectReferenceSigninToken breaks exactly one SigninToken prerequisite so
// composition must refuse it.
func rejectReferenceSigninToken(t *testing.T, c *reference.StoreConfiguration, reject string) {
	t.Helper()
	switch reject {
	case "":
	case "no-start":
		c.HTTPSocialOAuth.SigninStart = false
	case "signup":
		c.SocialOAuth.Signin.Signup = &reference.SocialOAuthSignupConfiguration{}
	case "no-audience":
		c.SocialOAuth.Providers = []oauth.Provider{tokenlessProvider{c.SocialOAuth.Providers[0]}}
	default:
		t.Fatal("unknown signin-token refusal row", reject)
	}
}

// setReferenceOIDCCredential enables or disables the linked user's provider
// credential for the controlled OIDC provider, the stored state a disabled
// credential or suspended sign-in method leaves behind.
func setReferenceOIDCCredential(t *testing.T, ctx context.Context, d reference.ReferenceDependencies, user identity.UserID, enabled bool) {
	t.Helper()
	changed, err := d.PostgreSQL.Raw().Exec(ctx, `UPDATE identity.credential_references c SET enabled=$3
 FROM identity.account_credentials m JOIN identity.accounts a ON a.tenant_id=m.tenant_id AND a.user_id=m.user_id AND a.account_id=m.account_id
 WHERE c.tenant_id=m.tenant_id AND c.user_id=m.user_id AND c.credential_id=m.credential_id AND a.tenant_id=$1 AND a.user_id=$2 AND a.provider='reference-oidc'`, otpTenant, user, enabled)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("could not change the linked provider credential", err)
	}
}

// setReferenceMFAActive marks the linked user MFA-enrolled or not.
func setReferenceMFAActive(t *testing.T, ctx context.Context, d reference.ReferenceDependencies, user identity.UserID, active bool) {
	t.Helper()
	factors := 0
	if active {
		factors = 1
	}
	changed, err := d.PostgreSQL.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=$3 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, user, factors)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("could not change the linked user's MFA enrollment", err)
	}
}

// platformToken describes one ID token a platform SDK could present.
type platformToken struct {
	subject, nonce string
	issuedAt       time.Time
	expiresAt      time.Time
	extra          map[string]any
	// key and issuer sign as another configured provider when set.
	key    *ecdsa.PrivateKey
	issuer string
}

// platformIDToken signs an ID token the way a platform SDK receives one from
// the provider: issued to the platform client, bound to the start's nonce.
func (p *referenceSocialOIDCIssuer) platformIDToken(t *testing.T, subject, nonce string) []byte {
	t.Helper()
	return p.signPlatformToken(t, platformToken{subject: subject, nonce: nonce})
}

func (p *referenceSocialOIDCIssuer) signPlatformToken(t *testing.T, spec platformToken) []byte {
	t.Helper()
	now := time.Now().UTC()
	issued := spec.issuedAt
	if issued.IsZero() {
		issued = now
	}
	key, issuer := p.key, p.server.URL
	if spec.key != nil {
		key, issuer = spec.key, spec.issuer
	}
	expires := spec.expiresAt
	if expires.IsZero() {
		expires = now.Add(5 * time.Minute)
	}
	values := map[string]any{"iss": issuer, "aud": referencePlatformAudience, "sub": spec.subject, "nonce": spec.nonce, "iat": issued.Unix(), "auth_time": issued.Unix(), "exp": expires.Unix()}
	for name, value := range spec.extra {
		values[name] = value
	}
	claims, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"social-test-key"}`))
	input := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	a, b, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	a.FillBytes(signature[:32])
	b.FillBytes(signature[32:])
	return []byte(input + "." + base64.RawURLEncoding.EncodeToString(signature))
}

func socialTransactionIntact(t *testing.T, ctx context.Context, d reference.ReferenceDependencies, transaction string) bool {
	t.Helper()
	var intact bool
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT version=1 AND secrets_erased_at IS NULL AND pkce_ciphertext IS NOT NULL AND state_proof_ciphertext IS NOT NULL FROM identity_social.transactions WHERE transaction_id=$1`, transaction).Scan(&intact); err != nil {
		t.Fatal(err)
	}
	return intact
}

// The redirect start r/start is already committed on the original flow. Token
// starts on the same flow are separate transactions under their own keys, so
// every refused row consumes only its own transaction. The successful signin
// runs last because issuing the session consumes the original flow.
func proveNativeSocialSigninToken(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, owner *oauthpg.SigninService, service *oauthpg.SigninCompletionService, r oauth.SigninStartRequest, start oauth.SigninStartResult, f *nativeSigninCompletionFixture) {
	t.Helper()
	startWith := func(key string, tokenMode bool) oauth.SigninStartResult {
		t.Helper()
		request := r
		request.TokenMode = tokenMode
		var err error
		request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		out, err := owner.SigninStart(ctx, request)
		if err != nil || out.TransactionID == "" || out.TransactionID == start.TransactionID {
			t.Fatal("separate signin start failed", key, err)
		}
		if tokenMode {
			if len(out.State) != 43 || len(out.Nonce) != 43 || out.State == out.Nonce || out.RedirectURI != (url.URL{}) {
				t.Fatal("token-mode start did not return a separate state and nonce")
			}
			replayed, err := owner.SigninStart(ctx, request)
			if err != nil || replayed.State != out.State || replayed.Nonce != out.Nonce || replayed.TransactionID != out.TransactionID || !replayed.ExpiresAt.Equal(out.ExpiresAt) {
				t.Fatal("token-mode retry renewed or replaced its transaction", err)
			}
		}
		return out
	}
	crossMode := r
	crossMode.TokenMode = true
	var conflict identity.ConflictError
	if _, err := owner.SigninStart(ctx, crossMode); !errors.As(err, &conflict) {
		t.Fatal("redirect idempotency key adopted token mode", err)
	}
	profile := c.SocialOAuth.Providers[0].Profile()
	presentKeyed := func(key, state string, token []byte) (oauth.SigninCallbackResult, error) {
		idempotency, err := identity.NewIdempotencyKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		return service.SigninToken(ctx, oauth.SigninTokenRequest{TenantID: r.TenantID, Provider: r.Provider, State: state, Credential: oauth.TokenCredential{IDToken: token, Audience: referencePlatformAudience}, IdempotencyKey: idempotency, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device})
	}
	present := func(state string, token []byte) (oauth.SigninCallbackResult, error) {
		return presentKeyed("native-signin-token-attempt", state, token)
	}
	noSession := func(result oauth.SigninCallbackResult) bool {
		return result.Session.Token == (session.Token{}) && result.CSRFToken == (session.CSRFToken{})
	}
	erased := func(transaction string) bool {
		t.Helper()
		var closed bool
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT version=2 AND secrets_erased_at IS NOT NULL AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL FROM identity_social.transactions WHERE transaction_id=$1`, transaction).Scan(&closed); err != nil {
			t.Fatal(err)
		}
		return closed
	}
	redirectOutcome := func(key, subject string) error {
		t.Helper()
		out := startWith(key, false)
		f.provider.authorizeSubject.Store(&subject)
		defer f.provider.authorizeSubject.Store(nil)
		client := *f.provider.server.Client()
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, out.RedirectURI.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		location, err := url.Parse(response.Header.Get("Location"))
		if err != nil || response.StatusCode != http.StatusSeeOther {
			t.Fatal("provider authorization did not return a code", response.StatusCode, err)
		}
		parsed, err := oauth.ParseQueryCallback(ctx, location.RawQuery, profile)
		if err != nil {
			t.Fatal(err)
		}
		defer parsed.Destroy()
		result, err := service.Callback(ctx, oauth.SigninCallbackRequest{Callback: parsed, TenantID: r.TenantID, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device})
		if err == nil || !noSession(result) {
			t.Fatal("redirect control unexpectedly issued a session", err)
		}
		return err
	}
	tokenOut := startWith("native-social-token", true)
	before := f.provider.exchanges.Load()

	// Cross-mode, both directions: neither attempt consumes either transaction.
	redirectState, redirectNonce := start.RedirectURI.Query().Get("state"), start.RedirectURI.Query().Get("nonce")
	if refused, err := present(redirectState, f.provider.platformIDToken(t, "stable-provider-subject", redirectNonce)); err == nil || !noSession(refused) {
		t.Fatal("signin-token completed a redirect-mode transaction", err)
	}
	if !socialTransactionIntact(t, ctx, d, start.TransactionID) {
		t.Fatal("refused cross-mode token consumed the redirect transaction")
	}
	parsed, err := oauth.ParseQueryCallback(ctx, (url.Values{"code": {"not-exchanged"}, "state": {tokenOut.State}, "iss": {profile.Issuer}}).Encode(), profile)
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Destroy()
	if refused, err := service.Callback(ctx, oauth.SigninCallbackRequest{Callback: parsed, TenantID: r.TenantID, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device}); err == nil || !noSession(refused) {
		t.Fatal("redirect callback completed a token-mode transaction", err)
	}
	if !socialTransactionIntact(t, ctx, d, tokenOut.TransactionID) || f.provider.exchanges.Load() != before {
		t.Fatal("refused cross-mode callback consumed the token transaction or exchanged")
	}

	// A rejected token is a definite refusal that consumes its transaction:
	// the same token and a corrected token both get the replayed outcome.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name string
		spec func(nonce string) platformToken
	}{
		{"other provider", func(nonce string) platformToken {
			return platformToken{subject: "stable-provider-subject", nonce: nonce, key: otherKey, issuer: "https://other-provider.example"}
		}},
		{"c_hash", func(nonce string) platformToken {
			return platformToken{subject: "stable-provider-subject", nonce: nonce, extra: map[string]any{"c_hash": "AAAAAAAAAAAAAAAAAAAAAA"}}
		}},
		{"issued before start", func(nonce string) platformToken {
			return platformToken{subject: "stable-provider-subject", nonce: nonce, issuedAt: time.Now().Add(-time.Hour)}
		}},
	} {
		out := startWith("native-social-token-"+strings.ReplaceAll(row.name, " ", "-"), true)
		rejected := f.provider.signPlatformToken(t, row.spec(out.Nonce))
		result, err := present(out.State, rejected)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || !noSession(result) || !erased(out.TransactionID) {
			t.Fatal("rejected token was not a definite refusal closing its transaction", row.name, err)
		}
		// The same key and token replay the original refusal; a corrected
		// token or another key is replayed and opens nothing.
		if again, err := present(out.State, rejected); !errors.As(err, &forbidden) || !noSession(again) {
			t.Fatal("same-key retry did not replay the original refusal", row.name, err)
		}
		for _, retry := range []func() (oauth.SigninCallbackResult, error){
			func() (oauth.SigninCallbackResult, error) {
				return present(out.State, f.provider.platformIDToken(t, "stable-provider-subject", out.Nonce))
			},
			func() (oauth.SigninCallbackResult, error) {
				return presentKeyed("native-signin-token-other-key", out.State, rejected)
			},
		} {
			again, err := retry()
			var replayed oauth.SigninTokenReplayedError
			if !errors.As(err, &replayed) || !noSession(again) || again.Session.CommandID != "" {
				t.Fatal("retry after a rejected token was not replayed", row.name, err)
			}
		}
	}

	// First sign-in of an unlinked subject and an MFA-enrolled user are
	// definite refusals on both paths: each closes its transaction, a token
	// retry is replayed, and the redirect path gives the same class.
	definite := func(name string, tokenErr, redirectErr error, tokenTransaction string) {
		t.Helper()
		var forbidden identity.ForbiddenError
		if !errors.As(tokenErr, &forbidden) || !errors.As(redirectErr, &forbidden) {
			t.Fatalf("%s was not a definite refusal on both paths: token %T, redirect %T", name, tokenErr, redirectErr)
		}
		if !erased(tokenTransaction) {
			t.Fatal(name, "refusal left the token transaction open")
		}
	}
	unlinked := startWith("native-social-token-unlinked", true)
	_, tokenErr := present(unlinked.State, f.provider.platformIDToken(t, "unlinked-provider-subject", unlinked.Nonce))
	redirectErr := redirectOutcome("native-social-redirect-unlinked", "unlinked-provider-subject")
	definite("unlinked subject", tokenErr, redirectErr, unlinked.TransactionID)
	if _, err := present(unlinked.State, f.provider.platformIDToken(t, "stable-provider-subject", unlinked.Nonce)); !errors.As(err, new(oauth.SigninTokenReplayedError)) {
		t.Fatal("retry after an unlinked-subject refusal was not replayed", err)
	}
	setReferenceOIDCCredential(t, ctx, d, f.user, false)
	disabled := startWith("native-social-token-disabled", true)
	// The redirect path shares this account read and is controlled by the
	// unlinked and MFA rows; one more redirect start on this flow exceeds its
	// start admission, so this row checks the token path only.
	_, tokenErr = present(disabled.State, f.provider.platformIDToken(t, "stable-provider-subject", disabled.Nonce))
	if !errors.As(tokenErr, new(identity.ForbiddenError)) || !erased(disabled.TransactionID) {
		t.Fatalf("disabled provider credential was not a definite refusal closing its transaction: %T", tokenErr)
	}
	setReferenceOIDCCredential(t, ctx, d, f.user, true)
	setReferenceMFAActive(t, ctx, d, f.user, true)
	mfa := startWith("native-social-token-mfa", true)
	_, tokenErr = present(mfa.State, f.provider.platformIDToken(t, "stable-provider-subject", mfa.Nonce))
	redirectErr = redirectOutcome("native-social-redirect-mfa", "stable-provider-subject")
	definite("MFA-enrolled user", tokenErr, redirectErr, mfa.TransactionID)
	setReferenceMFAActive(t, ctx, d, f.user, false)
	exchanged := f.provider.exchanges.Load()

	// An at_hash claim is accepted unverified; the session goes through the
	// shared account and session path.
	token := f.provider.signPlatformToken(t, platformToken{subject: "stable-provider-subject", nonce: tokenOut.Nonce, extra: map[string]any{"at_hash": "AAAAAAAAAAAAAAAAAAAAAA"}})
	result, err := present(tokenOut.State, token)
	if err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted || result.Session.Replayed || noSession(result) {
		t.Fatal("valid platform ID token did not issue one committed session", err)
	}
	signedIn, ok := result.Outcome.Identity()
	if !ok || signedIn.UserID != f.user || signedIn.Outcome != "signin" || signedIn.ProviderID != profile.ID || f.provider.exchanges.Load() != exchanged {
		t.Fatal("token signin selected another account or exchanged a code")
	}
	spec, err := result.Session.Session.Bindings()
	if err != nil || spec.UserID != f.user || spec.Authentication.Proof.Method != "oauth" || spec.Authentication.CredentialID == "" {
		t.Fatal("token signin fabricated session provenance", err)
	}
	if !erased(tokenOut.TransactionID) {
		t.Fatal("token signin retained one-use state custody")
	}
	// The same key and token replay the committed signin without credentials;
	// another token or key for the consumed transaction is replayed.
	historical, err := present(tokenOut.State, token)
	if err != nil || !historical.Session.Replayed || historical.Session.CommitOutcome != identity.CommitOutcomeCommitted || historical.Session.CommandID != result.Session.CommandID || !noSession(historical) {
		t.Fatal("same-key retry did not replay the committed signin without credentials", err)
	}
	for _, replay := range []func() (oauth.SigninCallbackResult, error){
		func() (oauth.SigninCallbackResult, error) {
			return present(tokenOut.State, f.provider.platformIDToken(t, "stable-provider-subject", tokenOut.Nonce))
		},
		func() (oauth.SigninCallbackResult, error) {
			return presentKeyed("native-signin-token-other-key", tokenOut.State, token)
		},
	} {
		replayed, err := replay()
		var typed oauth.SigninTokenReplayedError
		if !errors.As(err, &typed) || !noSession(replayed) || replayed.Session.CommandID != "" {
			t.Fatal("replayed token was not refused", err)
		}
	}
}

// The real configured graph links the account first. A fresh browser takes the
// public preauth, token-mode start and signin-token routes over HTTPS.
// accountRefusals runs only the account-state refusal rows on their own
// graph, so each half stays well inside the provider/IP admission budget.
func proveReferenceSocialSigninTokenHTTP(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, user identity.UserID, d reference.ReferenceDependencies, accountRefusals bool) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path, requestOrigin string, body any, headers map[string]string) *http.Response {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, strings.NewReader(string(encoded)))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", requestOrigin)
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		out, err := client.Do(r)
		if err != nil {
			t.Fatal("configured OAuth public request", err)
		}
		return out
	}
	preauth := post("/v1/session/preauth-issue", origin, map[string]any{"method": "oauth", "remember": false}, nil)
	var flow struct {
		FlowID string `json:"flowID"`
	}
	err = json.NewDecoder(preauth.Body).Decode(&flow)
	preauth.Body.Close()
	if preauth.StatusCode != 200 || err != nil || flow.FlowID == "" {
		t.Fatal("public OAuth original browser issuance failed", preauth.StatusCode, err)
	}
	startBody := map[string]any{"flowID": flow.FlowID, "provider": "reference-oidc", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true, "remember": false}
	startToken := func(key string) (string, string) {
		t.Helper()
		body := map[string]any{"mode": "token"}
		for name, value := range startBody {
			body[name] = value
		}
		out := post("/v1/oauth/signin-start", origin, body, map[string]string{"Idempotency-Key": key})
		var result struct{ State, Nonce, TransactionID, RedirectURI string }
		err := json.NewDecoder(out.Body).Decode(&result)
		out.Body.Close()
		if out.StatusCode != 200 || err != nil || len(result.State) != 43 || len(result.Nonce) != 43 || result.TransactionID == "" || result.RedirectURI != "" {
			t.Fatal("public token-mode initiation failed", out.StatusCode, err)
		}
		return result.State, result.Nonce
	}
	state, nonce := startToken("reference-http-token")
	if retried, again := startToken("reference-http-token"); retried != state || again != nonce {
		t.Fatal("HTTP token-mode retry renewed or replaced its transaction")
	}
	redirect := post("/v1/oauth/signin-start", origin, startBody, map[string]string{"Idempotency-Key": "reference-http-redirect"})
	var redirectResult struct{ RedirectURI string }
	err = json.NewDecoder(redirect.Body).Decode(&redirectResult)
	redirect.Body.Close()
	authorize, parseErr := url.Parse(redirectResult.RedirectURI)
	if redirect.StatusCode != 200 || err != nil || parseErr != nil {
		t.Fatal("public redirect initiation failed", redirect.StatusCode, err)
	}
	signinToken := func(requestOrigin, state, subject, nonce string) *http.Response {
		t.Helper()
		token := provider.platformIDToken(t, subject, nonce)
		defer clear(token)
		return post("/v1/oauth/signin-token", requestOrigin, map[string]any{"state": state, "idToken": string(token), "audience": referencePlatformAudience}, map[string]string{"Idempotency-Key": "reference-signin-token-attempt"})
	}
	refused := func(out *http.Response, status int, why string, code ...string) {
		t.Helper()
		var body struct{ Error string }
		decodeErr := json.NewDecoder(out.Body).Decode(&body)
		_, _ = io.Copy(io.Discard, out.Body)
		out.Body.Close()
		if out.StatusCode != status || len(out.Cookies()) != 0 || len(code) == 1 && (decodeErr != nil || body.Error != code[0]) {
			t.Fatal(why, out.StatusCode, body.Error)
		}
	}
	if accountRefusals {
		// An unlinked subject, a disabled provider credential and an MFA-enrolled
		// user are indistinguishable to the caller: the same definite refusal,
		// byte for byte, with no hint which account state refused it.
		publicRefusal := func(key, subject string, prepare, restore func()) string {
			t.Helper()
			refusedState, refusedNonce := startToken(key)
			prepare()
			defer restore()
			out := signinToken(origin, refusedState, subject, refusedNonce)
			body, err := io.ReadAll(out.Body)
			out.Body.Close()
			if err != nil || out.StatusCode != http.StatusForbidden || len(out.Cookies()) != 0 || out.Header.Get("Location") != "" {
				t.Fatal("account refusal was not a definite non-issuing 403", key, out.StatusCode, err)
			}
			refused(signinToken(origin, refusedState, "stable-provider-subject", refusedNonce), http.StatusConflict, "retry after an account refusal was not replayed", "replayed")
			var headers []string
			for _, name := range []string{"Content-Type", "Cache-Control", "Referrer-Policy", "X-Content-Type-Options", "Retry-After"} {
				headers = append(headers, name+"="+out.Header.Get(name))
			}
			return strings.Join(headers, "\n") + "\n" + string(body)
		}
		none := func() {}
		unlinkedResponse := publicRefusal("reference-http-token-unlinked", "unlinked-provider-subject", none, none)
		disabledResponse := publicRefusal("reference-http-token-disabled", "stable-provider-subject", func() { setReferenceOIDCCredential(t, ctx, d, user, false) }, func() { setReferenceOIDCCredential(t, ctx, d, user, true) })
		mfaResponse := publicRefusal("reference-http-token-mfa", "stable-provider-subject", func() { setReferenceMFAActive(t, ctx, d, user, true) }, func() { setReferenceMFAActive(t, ctx, d, user, false) })
		if unlinkedResponse != disabledResponse || unlinkedResponse != mfaResponse || !strings.HasSuffix(unlinkedResponse, `{"error":"denied"}`+"\n") {
			t.Fatalf("account refusals are distinguishable over HTTPS:\n%s\n---\n%s\n---\n%s", unlinkedResponse, disabledResponse, mfaResponse)
		}
		// The redirect callback refuses an MFA-enrolled user the same way: a
		// definite 403 with no session or cookie, never a session without MFA.
		mfaRedirect := post("/v1/oauth/signin-start", origin, startBody, map[string]string{"Idempotency-Key": "reference-http-redirect-mfa"})
		var mfaStart struct{ RedirectURI string }
		decodeErr := json.NewDecoder(mfaRedirect.Body).Decode(&mfaStart)
		mfaRedirect.Body.Close()
		if mfaRedirect.StatusCode != 200 || decodeErr != nil {
			t.Fatal("redirect initiation for the MFA row failed", mfaRedirect.StatusCode, decodeErr)
		}
		providerClient := *provider.server.Client()
		providerClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		authorized, err := providerClient.Get(mfaStart.RedirectURI)
		if err != nil {
			t.Fatal(err)
		}
		authorized.Body.Close()
		if authorized.StatusCode != http.StatusSeeOther || !strings.HasPrefix(authorized.Header.Get("Location"), endpoint+"/v1/oauth/callback?") {
			t.Fatal("provider authorization did not return to the callback", authorized.StatusCode)
		}
		issued := func() int {
			t.Helper()
			var n int
			if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := issued()
		setReferenceMFAActive(t, ctx, d, user, true)
		mfaCallback, err := client.Get(authorized.Header.Get("Location"))
		setReferenceMFAActive(t, ctx, d, user, false)
		if err != nil {
			t.Fatal(err)
		}
		refused(mfaCallback, http.StatusForbidden, "the redirect callback signed in an MFA-enrolled user")
		if after := issued(); after != before {
			t.Fatal("the redirect callback issued a session for an MFA-enrolled user", before, after)
		}
		return
	}
	before := provider.exchanges.Load()
	refused(signinToken(origin, authorize.Query().Get("state"), "stable-provider-subject", authorize.Query().Get("nonce")), http.StatusForbidden, "signin-token completed a redirect-mode transaction")
	crossCallback, err := client.Get(endpoint + "/v1/oauth/callback?" + (url.Values{"code": {"not-exchanged"}, "state": {state}, "iss": {provider.server.URL}}).Encode())
	if err != nil {
		t.Fatal(err)
	}
	refused(crossCallback, http.StatusForbidden, "redirect callback completed a token-mode transaction")
	refused(signinToken("https://foreign.example", state, "stable-provider-subject", nonce), http.StatusForbidden, "foreign origin reached signin-token")
	// A forged token, signed as another provider, is a definite 403 denied
	// that closes its own transaction: the same token and a corrected one are
	// then 409 replayed, never a retryable 503.
	forgedState, forgedNonce := startToken("reference-http-token-forged")
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := provider.signPlatformToken(t, platformToken{subject: "stable-provider-subject", nonce: forgedNonce, key: otherKey, issuer: "https://other-provider.example"})
	presentKeyed := func(key, state string, token []byte) *http.Response {
		t.Helper()
		return post("/v1/oauth/signin-token", origin, map[string]any{"state": state, "idToken": string(token), "audience": referencePlatformAudience}, map[string]string{"Idempotency-Key": key})
	}
	present := func(state string, token []byte) *http.Response {
		t.Helper()
		return presentKeyed("reference-signin-token-attempt", state, token)
	}
	refused(present(forgedState, forged), http.StatusForbidden, "forged token was not a definite denial", "denied")
	// Within the verifier's clock skew but already past its own expiry: the
	// evidence cannot outlive preparation, so it is refused definitely.
	expiredState, expiredNonce := startToken("reference-http-token-expired")
	refused(present(expiredState, provider.signPlatformToken(t, platformToken{subject: "stable-provider-subject", nonce: expiredNonce, expiresAt: time.Now().Add(-20 * time.Second)})), http.StatusForbidden, "expired evidence was not a definite denial", "denied")
	refused(signinToken(origin, expiredState, "stable-provider-subject", expiredNonce), http.StatusConflict, "corrected token reopened an expired-evidence refusal", "replayed")
	// A token bound to another nonce, or issued to another platform audience,
	// is the same definite 403 denied over HTTPS.
	nonceState, _ := startToken("reference-http-token-wrong-nonce")
	refused(present(nonceState, provider.signPlatformToken(t, platformToken{subject: "stable-provider-subject", nonce: "reference-http-token-foreign-nonce"})), http.StatusForbidden, "a token for another nonce was not a definite denial", "denied")
	audienceState, audienceNonce := startToken("reference-http-token-wrong-audience")
	refused(present(audienceState, provider.signPlatformToken(t, platformToken{subject: "stable-provider-subject", nonce: audienceNonce, extra: map[string]any{"aud": "reference-foreign-platform-client"}})), http.StatusForbidden, "a token for another audience was not a definite denial", "denied")
	refused(present(forgedState, forged), http.StatusForbidden, "same-key forged retry did not replay its refusal", "denied")
	refused(signinToken(origin, forgedState, "stable-provider-subject", forgedNonce), http.StatusConflict, "corrected token reopened a refused transaction", "replayed")
	refused(presentKeyed("reference-signin-token-other-key", forgedState, forged), http.StatusConflict, "another key reopened a refused transaction", "replayed")

	successToken := provider.platformIDToken(t, "stable-provider-subject", nonce)
	out := present(state, successToken)
	var status struct{ Status string }
	err = json.NewDecoder(out.Body).Decode(&status)
	out.Body.Close()
	if out.StatusCode != 200 || err != nil || status.Status != "signed_in" || len(out.Cookies()) != 2 || provider.exchanges.Load() != before {
		t.Fatal("public signin-token did not deliver one committed session", out.StatusCode, err)
	}
	csrf := ""
	for _, cookie := range out.Cookies() {
		if !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" || cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
			t.Fatal("token signin cookie scope or Remember choice changed")
		}
		if cookie.Name == "__Host-identity_csrf" {
			if cookie.HttpOnly {
				t.Fatal("token signin stranded the synchronizer token")
			}
			csrf = cookie.Value
		} else if !cookie.HttpOnly {
			t.Fatal("token signin authentication cookie became browser-readable")
		}
	}
	read := func(want bool) {
		t.Helper()
		got, err := client.Get(endpoint + "/v1/session/get")
		if err != nil {
			t.Fatal(err)
		}
		defer got.Body.Close()
		var state struct {
			Authenticated bool `json:"authenticated"`
			Principal     struct {
				UserID string `json:"userID"`
			} `json:"principal"`
		}
		if got.StatusCode != 200 || json.NewDecoder(got.Body).Decode(&state) != nil || state.Authenticated != want || want && state.Principal.UserID != string(user) {
			t.Fatal("common session owner did not read the token signin identity", got.StatusCode)
		}
	}
	read(true)
	historical := present(state, successToken)
	historicalBody, err := io.ReadAll(historical.Body)
	historical.Body.Close()
	if err != nil || historical.StatusCode != 200 || strings.TrimSpace(string(historicalBody)) != `{"status":"signed_in","replayed":true}` || len(historical.Cookies()) != 0 {
		t.Fatal("same-key retry did not replay the committed signin without cookies", historical.StatusCode, string(historicalBody))
	}
	refused(signinToken(origin, state, "stable-provider-subject", nonce), http.StatusConflict, "replayed platform token was not refused", "replayed")
	refused(presentKeyed("reference-signin-token-other-key", state, successToken), http.StatusConflict, "another key replayed a committed signin", "replayed")
	logout := post("/v1/session/signout", origin, map[string]any{}, map[string]string{"X-CSRF-Token": csrf})
	logout.Body.Close()
	if logout.StatusCode != 200 {
		t.Fatal("strict logout after token signin failed", logout.StatusCode)
	}
	read(false)
}

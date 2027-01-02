//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// A form_post provider links an existing account in two steps through real
// PostgreSQL: the cross-site POST proves the link transaction's one-use
// correlation and seals the provider form once, and the session-bearing
// callback completes the unchanged explicit link with that sealed result.
func TestReferencePostgresConfiguredOIDCNativeFormPostLink(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCNativeFormPostLink: true}, true)
}

// proveNativeSocialFormPostLink runs a form_post signin start first, so the
// form_post expansion and provider are the graph's own, and proves every
// link row on top of it with the signed-in password session of user.
func proveNativeSocialFormPostLink(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, origin string, provider *referenceSocialOIDCIssuer, user identity.UserID, cookies []*http.Cookie, wireCSRF string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	if c.SocialOAuth == nil || len(cookies) != 1 {
		t.Fatal("form_post link requires the configured RP graph and a password session")
	}
	fixture := &nativeSigninCompletionFixture{provider: provider, user: user, mode: "form-post"}
	ran := false
	fixture.afterStart = func(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, _ *oauthpg.SigninService, r oauth.SigninStartRequest, signin oauth.SigninStartResult) {
		ran = true
		// Another session of the same user: ownership is the starting
		// session bearer, not the user.
		other, _ := fresh()
		if len(other) != 1 || other[0].Value == cookies[0].Value {
			t.Fatal("no distinct second session")
		}
		proveNativeFormPostLinkRows(t, ctx, c, d, origin, provider, fixture.formPost, user, cookies[0].Value, wireCSRF, other[0].Value, r, signin)
	}
	proveNativeSocialSignin(t, ctx, c, d, origin, "complete", fixture)
	if !ran {
		t.Fatal("form_post signin start did not reach the link rows")
	}
}

func proveNativeFormPostLinkRows(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, origin string, issuer *referenceSocialOIDCIssuer, provider oauth.Provider, user identity.UserID, wireSession, wireCSRF, otherSession string, signinRequest oauth.SigninStartRequest, signin oauth.SigninStartResult) {
	t.Helper()
	n := *c.SocialOAuth
	linkSteps, err := (oauthpg.FormPostLinkMigrationSource{Schema: n.Schema, Version: 1}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	receiptSteps, err := (oauthpg.FormPostLinkReceiptMigrationSource{Schema: n.Schema, Version: 1}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(linkSteps, receiptSteps...) {
		if _, err := d.PostgreSQL.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("form_post link expansion", step.Version(), err)
		}
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	link, err := oauthpg.NewLinkService(d.PostgreSQL, oauthpg.LinkServiceConfig{
		Schema: n.Schema, ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID, Origin: n.Origin,
		Providers: []oauth.Provider{provider}, CallbackAllowlist: n.CallbackAllowlist,
		Session:  sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation},
		CSRFKeys: c.Session.CSRFKeys, Coordinator: n.Coordinator, Counters: n.Counters,
		Capability: n.Issuer, CapabilityPreparation: c.PasswordSignup.Preparation,
		MaximumDuration: n.MaximumDuration, StateLifetime: n.StateLifetime,
		AuditRetentionPolicyVersion: c.Session.Native.Execution.AuditRetentionVersion,
		IntentKey:                   n.IntentKey, CurrentStateKeyVersion: n.CurrentStateKeyVersion, StateKeys: n.StateKeys,
		CurrentPKCEKeyVersion: n.CurrentPKCEKeyVersion, PKCECommitmentKeys: n.PKCECommitmentKeys,
		CurrentEnvelopeKey: n.CurrentEnvelopeKey, EnvelopeKeys: n.EnvelopeKeys,
	})
	if err != nil {
		t.Fatal("native form_post link owner", err)
	}
	profile := provider.Profile()
	const network = "192.0.2.31"
	bearer := auth.NewBearerCredential(wireSession)
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal(err)
	}
	callbackURL, err := oauth.NewValidatedCallbackURL(n.CallbackAllowlist[0], n.CallbackAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	failureURL, err := oauth.NewValidatedCallbackURL(n.CallbackAllowlist[1], n.CallbackAllowlist)
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeSet(profile.Scopes)
	if err != nil {
		t.Fatal(err)
	}
	start := func(name string) oauth.LinkStartResult {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte("native-form-post-link-" + name))
		if err != nil {
			t.Fatal(err)
		}
		out, err := link.LinkStart(ctx, oauth.LinkStartRequest{
			TenantID: otpTenant, Provider: oauth.ProviderID(profile.ID), Callback: callbackURL, ErrorCallback: failureURL,
			Scopes: scopes, SignupDisabled: true, IdempotencyKey: key, Session: bearer, CSRFToken: csrf,
			Origin: origin, Network: network,
			Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
				Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
				Action: "identity.account.link-start", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
				Environment: authorization.Environment{Time: time.Now().UTC()},
			}},
		})
		if err != nil || out.TransactionID == "" || out.RedirectURI.Query().Get("response_mode") != "form_post" || out.FormPostCorrelation.Token() == "" || out.FormPostCorrelation.Token() == wireSession || out.State != "" {
			t.Fatal(name, "form_post link start did not return a form_post redirect with its own correlation", err)
		}
		return out
	}
	client := *issuer.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// page runs the provider page and returns the exact form it would POST.
	page := func(redirect url.URL, edit func(map[string]any)) string {
		t.Helper()
		if edit != nil {
			issuer.formPostClaims.Store(&edit)
			defer issuer.formPostClaims.Store(nil)
		}
		response, err := client.Get(redirect.String())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatal("provider form_post page", response.StatusCode, err)
		}
		return string(raw)
	}
	post := func(raw string, correlation auth.BearerCredential) (oauth.FormPostCallbackRequest, func()) {
		t.Helper()
		callback, err := oauth.ParseFormPostCallback(ctx, raw, profile)
		if err != nil {
			t.Fatal(err)
		}
		return oauth.FormPostCallbackRequest{Callback: callback, TenantID: otpTenant, Correlation: correlation, Origin: origin, Network: network}, callback.Destroy
	}
	completeWith := func(session auth.BearerCredential, result oauth.EncryptedIdentityResult) (oauth.CallbackResult, error) {
		return link.CompleteFormPostLink(ctx, oauth.FormPostLinkCompleteRequest{Result: result, TenantID: otpTenant, Provider: oauth.ProviderID(profile.ID), Session: session, Origin: origin, Network: network})
	}
	complete := func(result oauth.EncryptedIdentityResult) (oauth.CallbackResult, error) {
		return completeWith(bearer, result)
	}
	other := auth.NewBearerCredential(otherSession)
	// transaction reads one link transaction's receipt and closure.
	transaction := func(id string) (received, closed bool) {
		t.Helper()
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT form_post_received_at IS NOT NULL, secrets_erased_at IS NOT NULL FROM identity_social.transactions WHERE tenant_id=$1 AND transaction_id=$2 AND operation='identity.account.link-start' AND response_mode='form_post'`, otpTenant, id).Scan(&received, &closed); err != nil {
			t.Fatal("read form_post link transaction", err)
		}
		return received, closed
	}
	linkedAccounts := func() int {
		t.Helper()
		var count int
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.accounts WHERE user_id=$1 AND provider=$2`, string(user), profile.ID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	forbidden := func(err error) bool {
		var refused identity.ForbiddenError
		return errors.As(err, &refused)
	}
	if linkedAccounts() != 0 {
		t.Fatal("the user was linked before the form_post link")
	}

	// Purpose: the form_post signin transaction's state is not a link
	// transaction, whatever correlation it carries.
	signinRaw := page(signin.RedirectURI, nil)
	for name, correlation := range map[string]auth.BearerCredential{"signin correlation": signin.FormPostCorrelation, "flow bearer": signinRequest.FlowCookie} {
		request, destroy := post(signinRaw, correlation)
		if ok, err := link.FormPostLinkTransaction(ctx, request); ok || err != nil {
			t.Fatal(name, "a signin state was reported as a form_post link transaction", err)
		}
		if _, err := link.FormPostLinkCallbackRateSource(ctx, request); !forbidden(err) {
			t.Fatal(name, "a signin state was attributed as a form_post link", err)
		}
		if result, err := link.SealFormPostLinkResult(ctx, request, signinRaw); !forbidden(err) || result != "" {
			t.Fatal(name, "a signin state was sealed as a form_post link", err)
		}
		destroy()
	}

	a := start("a")
	aRaw := page(a.RedirectURI, nil)
	aPost, destroyA := post(aRaw, a.FormPostCorrelation)
	defer destroyA()
	if ok, err := link.FormPostLinkTransaction(ctx, aPost); !ok || err != nil {
		t.Fatal("the live form_post link transaction was not recognised", err)
	}
	// Mode: the same transaction stored in query mode is not a form_post link.
	if _, err := d.PostgreSQL.Raw().Exec(ctx, `UPDATE identity_social.transactions SET response_mode='query' WHERE tenant_id=$1 AND transaction_id=$2`, otpTenant, a.TransactionID); err != nil {
		t.Fatal(err)
	}
	if ok, err := link.FormPostLinkTransaction(ctx, aPost); ok || err != nil {
		t.Fatal("a query-mode link transaction was reported as a form_post link", err)
	}
	if result, err := link.SealFormPostLinkResult(ctx, aPost, aRaw); !forbidden(err) || result != "" {
		t.Fatal("a query-mode link transaction was sealed", err)
	}
	if _, err := d.PostgreSQL.Raw().Exec(ctx, `UPDATE identity_social.transactions SET response_mode='form_post' WHERE tenant_id=$1 AND transaction_id=$2`, otpTenant, a.TransactionID); err != nil {
		t.Fatal(err)
	}

	b := start("b")
	// Correlation: the session bearer, the signin correlation and another
	// link transaction's correlation are refused without a receipt.
	for name, correlation := range map[string]auth.BearerCredential{"session bearer": bearer, "signin correlation": signin.FormPostCorrelation, "another link's correlation": b.FormPostCorrelation} {
		request, destroy := post(aRaw, correlation)
		if _, err := link.FormPostLinkCallbackRateSource(ctx, request); !forbidden(err) {
			t.Fatal(name, "was attributed to the link transaction", err)
		}
		if result, err := link.SealFormPostLinkResult(ctx, request, aRaw); !forbidden(err) || result != "" {
			t.Fatal(name, "sealed the link transaction", err)
		}
		destroy()
		if received, closed := transaction(a.TransactionID); received || closed {
			t.Fatal(name, "recorded a receipt or closed the transaction")
		}
	}
	// Size: a form whose sealed result cannot fit the transport's result
	// cookie is refused before the receipt, leaving the transaction to
	// complete with its real form.
	if len(aRaw) >= 3500 {
		t.Fatal("provider form unexpectedly large", len(aRaw))
	}
	oversized := aRaw + "&user=" + strings.Repeat("x", 3500-len(aRaw))
	if result, err := link.SealFormPostLinkResult(ctx, aPost, oversized); err == nil || forbidden(err) || result != "" {
		t.Fatal("a form too large for the result cookie was sealed or refused as a proof failure", err)
	}
	if received, closed := transaction(a.TransactionID); received || closed {
		t.Fatal("an unsealable form spent the link transaction")
	}
	// Fit: a realistic maximal Apple form_post, an RS256 id_token with a
	// private-relay email and every Apple claim, a long code, the state, an
	// iss and the first-login user JSON with long non-ASCII names, seals
	// within the result limit.
	apple := start("apple-fit")
	appleRealRaw := page(apple.RedirectURI, nil)
	appleReal, err := url.ParseQuery(appleRealRaw)
	if err != nil {
		t.Fatal(err)
	}
	segment := func(v any) string {
		wire, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(wire)
	}
	now := time.Now().Unix()
	idToken := segment(map[string]any{"kid": "YuyXoY", "alg": "RS256"}) + "." + segment(map[string]any{
		"iss": "https://appleid.apple.com", "aud": "com.example.identity.production.web.service-identifier", "exp": now + 600, "iat": now,
		"sub": "001234." + strings.Repeat("0123456789abcdef", 2) + ".1234", "nonce": strings.Repeat("N", 43), "nonce_supported": true,
		"c_hash": strings.Repeat("C", 22), "at_hash": strings.Repeat("A", 22), "email": "x7k2m9q4ab@privaterelay.appleid.com", "email_verified": true,
		"is_private_email": true, "auth_time": now, "real_user_status": 2, "transfer_sub": "001234." + strings.Repeat("fedcba9876543210", 2) + ".4321",
	}) + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 256))
	userJSON, err := json.Marshal(map[string]any{"name": map[string]string{"firstName": strings.Repeat("Ä", 30), "lastName": strings.Repeat("Ö", 30)}, "email": "x7k2m9q4ab@privaterelay.appleid.com"})
	if err != nil {
		t.Fatal(err)
	}
	appleRaw := url.Values{"code": {"c" + strings.Repeat("0123456789abcdef", 4) + ".0.abcd." + strings.Repeat("Q", 22)}, "id_token": {idToken}, "state": {appleReal.Get("state")}, "iss": {appleReal.Get("iss")}, "user": {string(userJSON)}}.Encode()
	applePost, destroyApple := post(appleRealRaw, apple.FormPostCorrelation)
	appleSealed, err := link.SealFormPostLinkResult(ctx, applePost, appleRaw)
	destroyApple()
	if err != nil || appleSealed == "" || len(appleSealed) > 3755 {
		t.Fatal("a realistic maximal Apple form_post does not fit the result limit", len(appleRaw), len(appleSealed), err)
	}
	t.Logf("maximal Apple form_post: raw %d bytes, sealed result %d characters (limit %d)", len(appleRaw), len(appleSealed), oauth.MaxFormPostLinkResultBytes)
	// Bound: on B, the largest padded form that seals yields a
	// result within three characters of oauth.MaxFormPostLinkResultBytes
	// (base64url granularity), and the form one byte larger was refused
	// before the receipt, since the transaction was still unreceived.
	bound := b
	boundRaw := page(bound.RedirectURI, nil)
	boundPost, destroyBound := post(boundRaw, bound.FormPostCorrelation)
	pad := oauth.MaxFormPostLinkResultBytes*3/4 - (len(appleSealed)*3/4 - len(appleRaw)) - len(boundRaw) + 40
	refusedAbove, sealedAt := 0, oauth.EncryptedIdentityResult("")
	for ; pad > 0 && refusedAbove < 400; pad-- {
		result, err := link.SealFormPostLinkResult(ctx, boundPost, boundRaw+"&user="+strings.Repeat("x", pad))
		if err == nil {
			sealedAt = result
			break
		}
		if forbidden(err) {
			t.Fatal("an oversized form was refused as a proof failure", err)
		}
		if received, _ := transaction(bound.TransactionID); received {
			t.Fatal("an oversized form recorded the receipt")
		}
		refusedAbove++
	}
	destroyBound()
	if refusedAbove == 0 || sealedAt == "" || len(sealedAt) > oauth.MaxFormPostLinkResultBytes || len(sealedAt) < oauth.MaxFormPostLinkResultBytes-3 {
		t.Fatal("the seal bound is not at oauth.MaxFormPostLinkResultBytes", refusedAbove, len(sealedAt))
	}
	source, err := link.FormPostLinkCallbackRateSource(ctx, aPost)
	if err != nil || source.ProviderID != profile.ID || source.TransactionID != a.TransactionID || source.Lifetime != n.StateLifetime {
		t.Fatal("the correlated form_post link was not attributed to its transaction", err)
	}
	sealedA, err := link.SealFormPostLinkResult(ctx, aPost, aRaw)
	if err != nil || sealedA == "" || strings.Contains(string(sealedA), aPost.Correlation.Token()) {
		t.Fatal("the correlated form_post link was not sealed", err)
	}
	if received, closed := transaction(a.TransactionID); !received || closed {
		t.Fatal("sealing did not record exactly the receipt")
	}
	// Receipt: a second POST for the transaction is refused by the
	// compare-and-set, and is no longer attributed.
	if result, err := link.SealFormPostLinkResult(ctx, aPost, aRaw); !forbidden(err) || result != "" {
		t.Fatal("a second form_post POST was sealed", err)
	}
	if _, err := link.FormPostLinkCallbackRateSource(ctx, aPost); !forbidden(err) {
		t.Fatal("a received link transaction was attributed again", err)
	}

	// Received predicate: B was sealed at the bound, then its receipt is
	// removed; its result no longer completes.
	sealedB := sealedAt
	if _, err := d.PostgreSQL.Raw().Exec(ctx, `UPDATE identity_social.transactions SET form_post_received_at=NULL WHERE tenant_id=$1 AND transaction_id=$2`, otpTenant, b.TransactionID); err != nil {
		t.Fatal(err)
	}
	if out, err := complete(sealedB); !forbidden(err) || hasIdentity(out) || linkedAccounts() != 0 {
		t.Fatal("a result for a transaction without a receipt completed", err)
	}

	// Sealed result checks: results sealed under the configured envelope
	// keys with an expired deadline, or naming a transaction other than the
	// one its form's state names, are refused and change nothing.
	keys, err := keyring.New(n.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	envelopes, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	craft := func(transactionID string, expires time.Time, raw string) oauth.EncryptedIdentityResult {
		t.Helper()
		plain, err := json.Marshal(struct {
			Schema      uint8
			Purpose     string
			Transaction string
			ExpiresAt   time.Time
			Raw         string
		}{1, "link", transactionID, expires.UTC().Truncate(time.Second), raw})
		if err != nil {
			t.Fatal(err)
		}
		aad, err := envelope.NewContext(map[string]string{"profile": "identity-oauth-form-post-link-result-v1", "tenant": string(otpTenant), "provider": profile.ID, "purpose": "link"})
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := envelopes.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: n.CurrentEnvelopeKey, Context: aad})
		if err != nil {
			t.Fatal(err)
		}
		wire, err := sealed.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return oauth.EncryptedIdentityResult(base64.RawURLEncoding.EncodeToString(wire))
	}
	// The crafting matches the owner's own seal: a live copy of A's result
	// would be accepted, so the refusals below are the checks themselves.
	for name, result := range map[string]oauth.EncryptedIdentityResult{
		"expired sealed result":      craft(a.TransactionID, time.Now().Add(-time.Second), aRaw),
		"another sealed transaction": craft(b.TransactionID, time.Now().Add(time.Minute), aRaw),
	} {
		if out, err := complete(result); !forbidden(err) || hasIdentity(out) || linkedAccounts() != 0 {
			t.Fatal(name, "completed a link", err)
		}
		if _, closed := transaction(a.TransactionID); closed {
			t.Fatal(name, "closed the link transaction")
		}
	}

	// Front channel: a token bound to another code is refused before any
	// exchange; a subject the exchange does not repeat is refused after it.
	// Both are terminal for their transaction.
	for _, row := range []struct {
		name      string
		edit      func(map[string]any)
		exchanges int64
	}{
		{"c_hash for another code", func(c map[string]any) { c["c_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" }, 0},
		{"contradicting subject", func(c map[string]any) { c["sub"] = "another-provider-subject" }, 1},
	} {
		refused := start(strings.ReplaceAll(row.name, " ", "-"))
		raw := page(refused.RedirectURI, row.edit)
		request, destroy := post(raw, refused.FormPostCorrelation)
		result, err := link.SealFormPostLinkResult(ctx, request, raw)
		destroy()
		if err != nil {
			t.Fatal(row.name, "was not sealed: the POST does not verify the token", err)
		}
		before := issuer.exchanges.Load()
		out, err := complete(result)
		if !forbidden(err) || hasIdentity(out) || issuer.exchanges.Load() != before+row.exchanges || linkedAccounts() != 0 {
			t.Fatal(row.name, "was not a definite refusal", err, issuer.exchanges.Load()-before)
		}
		// The refusal is terminal: the same result cannot complete again and
		// nothing is exchanged again.
		if out, err := complete(result); err == nil || hasIdentity(out) || issuer.exchanges.Load() != before+row.exchanges || linkedAccounts() != 0 {
			t.Fatal(row.name, "was not terminal", err)
		}
	}

	// Another session of the same user holding the live result is refused
	// before any exchange and leaves it completable.
	before := issuer.exchanges.Load()
	if out, err := completeWith(other, sealedA); !forbidden(err) || hasIdentity(out) || issuer.exchanges.Load() != before || linkedAccounts() != 0 {
		t.Fatal("another session completed the sealed result", err)
	}
	if _, closed := transaction(a.TransactionID); closed {
		t.Fatal("another session's refusal closed the transaction")
	}
	// The proved result links the user once; completing it again replays the
	// committed link without another exchange, for the same session only.
	linked, err := complete(sealedA)
	account, ok := linked.Outcome.Identity()
	if err != nil || !ok || account.UserID != user || account.AccountID == "" || account.ProviderID != profile.ID || account.ProviderSubject != "stable-provider-subject" || account.Outcome != "link" || issuer.exchanges.Load() != before+1 {
		t.Fatal("the sealed form_post result did not link the user", err)
	}
	replayed, err := complete(sealedA)
	again, ok := replayed.Outcome.Identity()
	if err != nil || !ok || again != account || issuer.exchanges.Load() != before+1 || linkedAccounts() != 1 {
		t.Fatal("completing the committed form_post link again did not replay it", err)
	}
	if out, err := completeWith(other, sealedA); !forbidden(err) || hasIdentity(out) || issuer.exchanges.Load() != before+1 || linkedAccounts() != 1 {
		t.Fatal("another session replayed the committed form_post link", err)
	}
	if received, closed := transaction(a.TransactionID); !received || !closed {
		t.Fatal("the linked transaction was not closed with its receipt")
	}
}

func hasIdentity(out oauth.CallbackResult) bool {
	_, ok := out.Outcome.Identity()
	return ok
}

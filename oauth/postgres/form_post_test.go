package postgres

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestFormPostResponseModeIsSigninAndLinkOnly(t *testing.T) {
	for _, operation := range []string{"identity.oauth.signin-start", "identity.account.link-start", "identity.oauth.reauthentication-start"} {
		if !rpResponseMode("query", operation) {
			t.Fatalf("query refused for %s", operation)
		}
		if rpResponseMode("form_post", operation) != (operation == "identity.oauth.signin-start" || operation == "identity.account.link-start") {
			t.Fatalf("form_post admission wrong for %s", operation)
		}
	}
	for _, mode := range []string{"", "fragment", "FORM_POST"} {
		if rpResponseMode(mode, "identity.oauth.signin-start") {
			t.Fatalf("%q admitted", mode)
		}
	}
}

func TestFormPostMigrationSplitsValidationFromTheLockingStep(t *testing.T) {
	steps, err := (FormPostMigrationSource{Schema: "identity_social", Version: 7}).Load(context.Background())
	if err != nil || len(steps) != 2 || steps[0].Version() != migrations.Version(7) || steps[1].Version() != migrations.Version(8) {
		t.Fatal("form_post migration", err)
	}
	add, validate := steps[0].UpSQL(), steps[1].UpSQL()
	for _, want := range []string{"SET LOCAL lock_timeout='2s'", "NOT VALID", "operation='identity.oauth.signin-start'", "DROP CONSTRAINT transactions_response_mode_check", `"identity_social".transactions`} {
		if !strings.Contains(add, want) {
			t.Fatalf("adding step lacks %q", want)
		}
	}
	if strings.Contains(add, "VALIDATE") {
		t.Fatal("the locking step also scans the table")
	}
	if !strings.Contains(validate, "VALIDATE CONSTRAINT transactions_response_mode_form_post_check") || strings.Contains(validate, "DROP") || strings.Contains(validate, "ADD") {
		t.Fatal("validation step is not validation alone")
	}
	for name, source := range map[string]FormPostMigrationSource{"no version": {Schema: "identity_social"}, "bad schema": {Schema: "bad-schema", Version: 1}, "no room for the second step": {Schema: "identity_social", Version: migrations.Version(math.MaxInt64)}} {
		if _, err := source.Load(context.Background()); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func formPostServiceProfile(p oauth.ProviderProfile) oauth.ProviderProfile {
	p.ResponseMode = "form_post"
	p.RedirectURI = "https://app.example/v1/oauth/callback/form-post"
	return p
}

// A form_post provider refuses token and popup signin starts and token-mode
// link starts before any IO, while an ordinary start reaches IO.
func TestFormPostProviderRefusesOtherModes(t *testing.T) {
	p := signinOutputFixture(t)
	s := p.service
	s.config.Origin = p.request.Origin
	s.config.CallbackAllowlist = []string{"https://app.example/complete"}
	query := s.profiles[string(p.request.Provider)]
	// A token-capable provider with this ID, so the token row reaches the
	// form_post check rather than failing for lack of a token verifier.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: query.ID, Version: 1, Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: "https://app.example/callback", ClientID: "client", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid"}, Algorithms: []string{"ES256"}, KeySet: &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, Timeout: time.Second, PlatformAudiences: []string{"com.example.ios"}})
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	if s.providers, err = oauth.NewProviderRegistry(verifier); err != nil {
		t.Fatal(err)
	}
	ack := popupAcknowledgement(t, 7)
	modes := map[string]func(*oauth.SigninStartRequest){
		"token mode": func(r *oauth.SigninStartRequest) { r.TokenMode = true },
		"popup mode": func(r *oauth.SigninStartRequest) { r.Popup = ack.Commitment() },
	}
	profileRefusal := func(err error) bool {
		var invalid identity.InvalidInputError
		return errors.As(err, &invalid) && invalid.Field == "oauth_signin_profile"
	}
	// Control: on the query provider both modes pass the profile check and
	// only fail later, at IO this fixture does not provide.
	for name, change := range modes {
		r := p.request
		change(&r)
		if _, err := s.SigninStart(context.Background(), r); profileRefusal(err) {
			t.Fatalf("control: %s refused on a query provider: %v", name, err)
		}
	}
	profile := formPostServiceProfile(query)
	s.profiles[profile.ID] = profile
	for name, change := range modes {
		r := p.request
		change(&r)
		if _, err := s.SigninStart(context.Background(), r); !profileRefusal(err) {
			t.Fatalf("%s on a form_post provider: %v", name, err)
		}
	}
	scopes, err := oauth.NewScopeSet(profile.Scopes)
	if err != nil {
		t.Fatal(err)
	}
	link := &LinkService{config: func() LinkServiceConfig {
		return LinkServiceConfig{Origin: p.request.Origin, CallbackAllowlist: []string{"https://app.example/complete"}}
	}}
	callback, err := oauth.NewValidatedCallbackURL("https://app.example/complete", []string{"https://app.example/complete"})
	if err != nil {
		t.Fatal(err)
	}
	request := oauth.LinkStartRequest{Origin: p.request.Origin, Scopes: scopes, Callback: callback, ErrorCallback: callback}
	if !link.validStartRequest(request, query) {
		t.Fatal("control: a query link start was refused")
	}
	// v1 requires explicit linking for the Apple form_post profile: a
	// redirect link start accepts it, a token-mode one never does.
	if !link.validStartRequest(request, profile) {
		t.Fatal("a redirect link start refused the form_post provider")
	}
	request.TokenMode = true
	if link.validStartRequest(request, profile) {
		t.Fatal("a token-mode link start accepted a form_post provider")
	}
}

// The frozen response mode keeps query and form_post callbacks apart both
// ways at the stored-transaction authentication.
func TestFormPostAndQueryCallbacksCannotCompleteEachOther(t *testing.T) {
	for _, test := range []struct {
		name                string
		formPostTransaction bool
		formPostCallback    bool
	}{
		{"query transaction by query callback", false, false},
		{"query transaction by form_post callback", false, true},
		{"form_post transaction by form_post callback", true, true},
		{"form_post transaction by query callback", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := signinOutputFixture(t)
			if test.formPostTransaction {
				id := p.input.Provider
				p.service.profiles[id] = formPostServiceProfile(p.service.profiles[id])
			}
			_, out, r, now := signinCallbackModesFixtureFrom(t, p, false, nil)
			// The callback's profile is the configured one in the other mode
			// when it crosses modes, so only the mode differs.
			profile := r.Callback.Profile()
			values := url.Values{"code": {"provider-code"}, "state": {out.Binding.State}, "iss": {profile.Issuer}}
			var callback oauth.Callback
			var err error
			if test.formPostCallback {
				values.Set("id_token", "a.b.c")
				if !test.formPostTransaction {
					profile.ResponseMode = "form_post"
				}
				callback, err = oauth.ParseFormPostCallback(context.Background(), values.Encode(), profile)
			} else {
				if test.formPostTransaction {
					profile.ResponseMode = "query"
				}
				callback, err = oauth.ParseQueryCallback(context.Background(), values.Encode(), profile)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer callback.Destroy()
			r.Callback = callback
			if test.formPostTransaction {
				b := out.Binding.Input.Binding
				r.FlowCookie = p.service.formPostCorrelation(b.TenantID, b.RecordID)
			}
			stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
			if err != nil {
				t.Fatal(err)
			}
			flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, now)
			defer flow.destroy()
			if admitted := err == nil; admitted != (test.formPostTransaction == test.formPostCallback) {
				t.Fatal("cross-mode admission mismatch", err)
			}
		})
	}
}

// The public rate source takes only public request shapes: a form_post
// callback is refused at entry, before any lookup, and is attributed only
// through FormPostCallbackRateSource.
func TestSigninCallbackRateSourceRefusesTheFormPostShape(t *testing.T) {
	p := signinOutputFixture(t)
	id := p.input.Provider
	p.service.profiles[id] = formPostServiceProfile(p.service.profiles[id])
	_, _, r, _ := signinCallbackModesFixtureFrom(t, p, false, nil)
	if !r.Callback.FormPost() {
		t.Fatal("fixture did not parse a form_post callback")
	}
	_, err := p.service.SigninCallbackRateSource(context.Background(), r)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "oauth_signin_callback" {
		t.Fatal("public rate source accepted a form_post callback", err)
	}
}

// A form_post transaction proves its browser only by the correlation derived
// for that tenant and transaction. The multi-use flow bearer, which a
// pre-correlation frontchannel cookie held, is a definite refusal, as is the
// correlation of any other transaction, tenant or key, or of an expired
// preauth. A query transaction never accepts a correlation.
func TestFormPostCallbackBrowserIsTheCorrelationOnly(t *testing.T) {
	p := signinOutputFixture(t)
	id := p.input.Provider
	p.service.profiles[id] = formPostServiceProfile(p.service.profiles[id])
	_, out, r, now := signinCallbackModesFixtureFrom(t, p, false, nil)
	if !r.Callback.FormPost() {
		t.Fatal("fixture did not parse a form_post callback")
	}
	b := out.Binding.Input.Binding
	correlation := p.service.formPostCorrelation(b.TenantID, b.RecordID)
	if len(correlation.Token()) != 43 || correlation.Token() == p.service.formPostCorrelation(b.TenantID, b.RecordID+"x").Token() || correlation.Token() == p.service.formPostCorrelation("another-tenant", b.RecordID).Token() {
		t.Fatal("correlation is not a 32-byte value bound to tenant and transaction")
	}
	if correlation.Token() == string(p.service.popupChannel(b.TenantID, b.RecordID)) {
		t.Fatal("correlation shares the popup channel derivation")
	}
	stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	authenticate := func(t *testing.T, cookie auth.BearerCredential, at time.Time) error {
		t.Helper()
		request := r
		request.FlowCookie = cookie
		flow, err := p.service.authenticateSigninCallback(context.Background(), request, stored, p.flow, out.StateProofCiphertext, at)
		flow.destroy()
		return err
	}
	if err := authenticate(t, correlation, now); err != nil {
		t.Fatal("transaction correlation refused", err)
	}
	otherKey := *p.service
	otherKey.config.IntentKey[0] ^= 1
	spec, err := p.flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		cookie auth.BearerCredential
		at     time.Time
	}{
		"flow bearer":             {p.request.FlowCookie, now},
		"other transaction":       {p.service.formPostCorrelation(b.TenantID, b.RecordID+"x"), now},
		"other tenant":            {p.service.formPostCorrelation("another-tenant", b.RecordID), now},
		"other intent key":        {otherKey.formPostCorrelation(b.TenantID, b.RecordID), now},
		"expired preauth":         {correlation, spec.Binding.ExpiresAt},
		"one bit off correlation": {auth.NewBearerCredential(flipLastCorrelationBit(correlation.Token())), now},
	} {
		t.Run(name, func(t *testing.T) {
			var forbidden identity.ForbiddenError
			if err := authenticate(t, test.cookie, test.at); !errors.As(err, &forbidden) {
				t.Fatal("form_post browser not definitely refused", err)
			}
		})
	}
	query := signinOutputFixture(t)
	_, queryOut, queryRequest, queryNow := signinCallbackModesFixtureFrom(t, query, false, nil)
	queryStored, err := query.openTransaction(context.Background(), queryOut.Binding, queryOut.BindingCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	qb := queryOut.Binding.Input.Binding
	queryRequest.FlowCookie = query.service.formPostCorrelation(qb.TenantID, qb.RecordID)
	flow, err := query.service.authenticateSigninCallback(context.Background(), queryRequest, queryStored, query.flow, queryOut.StateProofCiphertext, queryNow)
	flow.destroy()
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) {
		t.Fatal("query transaction accepted a correlation", err)
	}
}

// flipLastCorrelationBit changes the lowest meaningful bit of a canonical
// 43-character encoding of 32 bytes, keeping it canonical.
func flipLastCorrelationBit(wire string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, wire[42])
	return wire[:42] + string(alphabet[i^4])
}

// The correlation proves nothing once the original preauth has expired, even
// while the RP transaction is still live: the preauth window is checked on
// its own, not inherited from the transaction.
func TestFormPostCallbackBrowserRequiresTheLivePreauth(t *testing.T) {
	p := signinOutputFixture(t)
	id := p.input.Provider
	p.service.profiles[id] = formPostServiceProfile(p.service.profiles[id])
	_, out, r, now := signinCallbackModesFixtureFrom(t, p, false, nil)
	v := out.Binding
	spec, err := p.flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	expired := spec.Binding.ExpiresAt
	if !expired.Before(v.ExpiresAt) {
		v.ExpiresAt = expired.Add(time.Minute)
	}
	b := v.Input.Binding
	scope := signinBrowserScope{Tenant: r.TenantID, FlowID: spec.Binding.ID, Cookie: p.service.formPostCorrelation(b.TenantID, b.RecordID), Remember: spec.Binding.Intent.Remember, Origin: r.Origin, Callback: v.Input.Callback}
	if err := p.service.checkSigninCallbackBrowser(scope, v, p.flow, now); err != nil {
		t.Fatal("live preauth correlation refused", err)
	}
	for name, at := range map[string]time.Time{"at preauth expiry": expired, "after preauth expiry": expired.Add(time.Second)} {
		if !at.Before(v.ExpiresAt) {
			t.Fatal("fixture transaction does not outlive the preauth")
		}
		var forbidden identity.ForbiddenError
		if err := p.service.checkSigninCallbackBrowser(scope, v, p.flow, at); !errors.As(err, &forbidden) {
			t.Fatal(name, "correlation admitted on an expired preauth", err)
		}
	}
}

func TestFormPostLinkMigrationSplitsValidationFromTheLockingStep(t *testing.T) {
	steps, err := (FormPostLinkMigrationSource{Schema: "identity_social", Version: 9}).Load(context.Background())
	if err != nil || len(steps) != 3 || steps[0].Version() != migrations.Version(9) || steps[1].Version() != migrations.Version(10) || steps[2].Version() != migrations.Version(11) {
		t.Fatal("form_post link migration", err)
	}
	if cutover := steps[2].UpSQL(); !strings.Contains(cutover, "SET LOCAL lock_timeout='2s'") || !strings.Contains(cutover, "DROP CONSTRAINT transactions_response_mode_form_post_check") || !strings.Contains(cutover, "RENAME CONSTRAINT transactions_response_mode_form_post_link_check TO transactions_response_mode_form_post_check") || strings.Contains(cutover, "VALIDATE") {
		t.Fatal("the cutover is not the drop and rename together")
	}
	add, validate := steps[0].UpSQL(), steps[1].UpSQL()
	for _, want := range []string{"SET LOCAL lock_timeout='2s'", "NOT VALID", "'identity.account.link-start'", "'identity.oauth.signin-start'", `"identity_social".transactions`} {
		if !strings.Contains(add, want) {
			t.Fatalf("adding step lacks %q", want)
		}
	}
	if strings.Contains(add, "VALIDATE") || strings.Contains(add, "DROP") || !strings.Contains(validate, "VALIDATE CONSTRAINT transactions_response_mode_form_post_link_check") || strings.Contains(validate, "DROP") {
		t.Fatal("the steps do not split adding, validation and the cutover")
	}
	for name, source := range map[string]FormPostLinkMigrationSource{"no version": {Schema: "identity_social"}, "bad schema": {Schema: "bad-schema", Version: 1}, "no room for the second step": {Schema: "identity_social", Version: migrations.Version(math.MaxInt64)}, "no room for the cutover": {Schema: "identity_social", Version: migrations.Version(math.MaxInt64 - 1)}} {
		if _, err := source.Load(context.Background()); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestFormPostLinkReceiptMigrationIsCatalogOnlyThenValidation(t *testing.T) {
	steps, err := (FormPostLinkReceiptMigrationSource{Schema: "identity_social", Version: 12}).Load(context.Background())
	if err != nil || len(steps) != 2 || steps[0].Version() != migrations.Version(12) || steps[1].Version() != migrations.Version(13) {
		t.Fatal("form_post link receipt migration", err)
	}
	add, validate := steps[0].UpSQL(), steps[1].UpSQL()
	for _, want := range []string{"SET LOCAL lock_timeout='2s'", "ADD COLUMN form_post_received_at timestamptz;", "NOT VALID", "operation='identity.account.link-start'", `"identity_social".transactions`} {
		if !strings.Contains(add, want) {
			t.Fatalf("adding step lacks %q", want)
		}
	}
	if strings.Contains(add, "DEFAULT") || strings.Contains(add, "VALIDATE") || !strings.Contains(validate, "VALIDATE CONSTRAINT transactions_form_post_received_check") || strings.Contains(validate, "ADD") {
		t.Fatal("the receipt steps do not split a catalog-only add from validation")
	}
	for name, source := range map[string]FormPostLinkReceiptMigrationSource{"no version": {Schema: "identity_social"}, "bad schema": {Schema: "bad-schema", Version: 1}, "no room for the second step": {Schema: "identity_social", Version: migrations.Version(math.MaxInt64)}} {
		if _, err := source.Load(context.Background()); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

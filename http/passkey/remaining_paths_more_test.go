package passkeyhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
)

// An authenticated registration state names exactly its session's owner.
func TestRegistrationStateNamesItsAuthenticatedOwner(t *testing.T) {
	c, _, _, cookie, _, _ := registrationFixture(t)
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := c.Sessions.Get(t.Context(), session.GetRequest{TenantID: "tenant-a", Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("the fixture session did not authenticate", err)
	}
	tenant, user, ok := RegistrationState{&registrationState{read: read}}.Principal()
	if !ok || tenant != "tenant-a" || user != "user-a" {
		t.Fatal("an authenticated registration state named the wrong owner", tenant, user, ok)
	}
}

// A lapse at authentication or just before native options stops registration.
func TestRegistrationLapsesAtAuthenticationAndHandling(t *testing.T) {
	for _, fresh := range []int{0, 5} {
		c, owner, _, cookie, device, csrf := scriptedRegistrationFixture(t)
		c.Now = steppedClock(c.Now(), fresh)
		h, err := NewRegistrationOptionsHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, registrationRequest("register-options", registrationOptionsWire, cookie, device, csrf))
		if w.Code != http.StatusServiceUnavailable || owner.deniedEnrollment.options != 0 {
			t.Fatal("a lapsing registration reached native options", fresh, w.Code, w.Body.String())
		}
	}
}

// Session deletion options refuse a valid but uncommitted receipt.
func TestSessionDeletionOptionsRefusesAnUncommittedReceipt(t *testing.T) {
	c, owner, _, _, cookie, csrf := sessionDeletionFixture(t)
	out := sessionDeletionObservation(t, identity.CommitOutcomeNotCommitted, true)
	owner.err = nil
	owner.optionsResult = passkey.KeyedAssertionOptionsResult{CommandID: out.CommandID, Receipt: out.Receipt, Replayed: true}
	h, err := NewSessionDeletionHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, deletionRequest(sessionDeletionOptionsWire, cookie, csrf))
	if w.Code != http.StatusServiceUnavailable || owner.options != 1 || strings.Contains(w.Body.String(), `"options"`) {
		t.Fatal("an uncommitted deletion options receipt was delivered", w.Code, w.Body.String())
	}
}

// Rebinding refuses invalid middleware for both the protected pipeline and
// the registration union dispatcher.
func TestRebindingRefusesInvalidMiddleware(t *testing.T) {
	invalid := []identityhttp.MiddlewareDescriptor{{Owner: "extension", Middleware: identityhttp.Middleware{Name: "custody", Order: 1, Handler: func(next http.Handler) http.Handler { return next }}}}
	signin, _, _, _ := signinFixture(t)
	h, err := NewSigninOptionsHandler(signin)
	if err != nil {
		t.Fatal(err)
	}
	if rebound, err := h.(*protectedPipeline).WithOperationMiddleware(invalid); rebound != nil || err == nil {
		t.Fatal("a pipeline accepted invalid middleware")
	}
	c, _, _, _ := signupFixture(t)
	enrollment, _, _, _, _, _ := registrationFixture(t)
	c.OptionsRate, c.VerificationRate = enrollment.OptionsRate, enrollment.VerificationRate
	union, err := selectedRegistrationHandler(FeatureConfig{Registration: &enrollment, Signup: &c}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if rebound, err := union.(*registrationDispatcher).WithOperationMiddleware(invalid); rebound != nil || err == nil {
		t.Fatal("the dispatcher accepted invalid middleware")
	}
}

// A query with more fields than the decoder admits is refused before the
// session read.
func TestListHandlerRefusesTooManyQueryFields(t *testing.T) {
	c, owner, reader, cookie := inventoryFixture(t)
	h, err := NewListHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, listRequest(cookie, strings.TrimSuffix(strings.Repeat("a=1&", 65), "&")))
	if w.Code != http.StatusBadRequest || owner.calls != 0 || reader.reads != 0 {
		t.Fatal("an oversized query reached the session", w.Code, w.Body.String())
	}
}

// A challenge whose reveal-once proof was already transferred cannot be
// delivered.
func TestSigninMFAChallengeRefusesASpentProof(t *testing.T) {
	c, base, flow, device := signinFixture(t)
	c.MFAContinuation = true
	now := c.Now()
	c.Now = func() time.Time { return now }
	signer, err := capability.NewHMACSHA256Signer("synthetic", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "AgICAgICAgICAgICAgICAg", Issuer: "https://issuer.example", Tenant: "tenant-a", Subject: "user-a", Audiences: []string{c.Audience}, Resource: "identity.mfa/user-a", Operation: "identity.mfa.complete", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	receipt := updateObservation(t, identity.CommitOutcomeCommitted).Receipt
	receipt.Binding.OperationID = "identity.passkey.signin-verify"
	receipt.Binding.SchemaID = "identity.passkey.signin-verify.native-v1"
	receipt.Binding.RecordID = string(receipt.Binding.CommandID)
	receipt.Binding.CorrelationID = string(receipt.Binding.CommandID)
	receipt.Feature.Operation.OperationID = receipt.Binding.OperationID
	receipt.Feature.Operation.SchemaID = receipt.Binding.SchemaID
	receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = 0, 1
	if err := receipt.Validate(); err != nil {
		t.Fatal(err)
	}
	owner := &challengeSignin{deniedSignin: base, result: passkey.SigninResult{Receipt: receipt, Challenge: &passkey.SigninMFAChallenge{ID: "AgICAgICAgICAgICAgICAg", Method: "totp", ExpiresAt: now.Add(time.Minute), Proof: proof}}}
	c.Service = owner
	h, err := NewSigninVerifyHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, signinRequest("signin-verify", `{"mode":"identified","flowID":"AAAAAAAAAAAAAAAAAAAAAQ","identifier":"person@example.invalid","commandID":"`+string(receipt.Binding.CommandID)+`","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAw","response":{}}`, flow, device))
	if w.Code == http.StatusOK || w.Header().Get("X-MFA-Token") != "" {
		t.Fatal("a spent challenge proof was delivered", w.Code, w.Body.String())
	}
}

// cancellingBody cancels its request the moment the body is read.
type cancellingBody struct{ cancel context.CancelFunc }

func (b cancellingBody) Read([]byte) (int, error) {
	b.cancel()
	return 0, context.Canceled
}

func (cancellingBody) Close() error { return nil }

// A request cancelled while its body is read is unavailable, not invalid.
func TestSigninIngressReportsCancellationDuringTheBody(t *testing.T) {
	c, owner, flow, device := scriptedSigninFixture(t)
	h, err := NewSigninOptionsHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := signinRequest("signin-options", signinIdentifiedWire, flow, device).WithContext(ctx)
	r.Body = cancellingBody{cancel}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || owner.deniedSignin.options != 0 {
		t.Fatal("a cancelled body read was not reported unavailable", w.Code, w.Body.String())
	}
}

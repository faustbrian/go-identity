package emailhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	email "github.com/faustbrian/go-identity/email"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	"github.com/faustbrian/go-identity/session"
)

// signinService is the native confirm-and-signin owner seen by transport.
type signinService struct {
	calls  int
	last   email.VerificationSigninRequest
	result func(email.VerificationSigninRequest) (email.VerificationSigninResult, error)
}

func (s *signinService) VerificationConfirmAndSignin(_ context.Context, r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
	s.calls++
	s.last = r
	return s.result(r)
}

func (*signinService) VerificationSigninRecover(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (identity.CommandResult, error) {
	return identity.CommandResult{}, identity.UnavailableError{}
}

func signinDevice() session.BrowserDeviceConfig {
	key, _ := session.NewBrowserDeviceKey(1, bytes.Repeat([]byte{42}, 32))
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	return session.BrowserDeviceConfig{Namespace: "email-signin-device", Keys: []session.BrowserDeviceKey{key}, ActiveVersion: 1, Lifetime: time.Hour, Cookie: cookie}
}

type signinFixture struct {
	t *testing.T
	// sessionAudience, when set, replaces the configured audience in the
	// issued session.
	sessionAudience string
	// child is the sign-in command the native owner last committed.
	child   identity.CommandID
	config  emailhttp.VerificationSigninConfig
	owner   *owner
	service *signinService
	body    string
	now     time.Time
}

func newSigninFixture(t *testing.T) *signinFixture {
	t.Helper()
	confirmation, o, body := fixture(t)
	flow, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	sessionCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	f := &signinFixture{t: t, owner: o, service: &signinService{}, body: body, now: confirmation.Now()}
	f.config = emailhttp.VerificationSigninConfig{Confirmation: confirmation, Service: f.service, FlowCookie: flow, SessionCookie: sessionCookie, Device: signinDevice(), Audience: "identity"}
	f.service.result = f.signedIn
	return f
}

// request is the original browser: the confirmation body with its flow and
// device cookies, and no ambient session.
func (f *signinFixture) request(t *testing.T) *http.Request {
	t.Helper()
	r := request(f.body)
	r.Header.Del("Cookie")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"})
	codec, err := session.NewBrowserDeviceCodec(signinDevice())
	if err != nil {
		t.Fatal(err)
	}
	device, err := codec.Issue(context.Background(), f.now, "tenant-a", "https://tenant.example")
	if err != nil {
		t.Fatal(err)
	}
	r.AddCookie((&http.Response{Header: http.Header{"Set-Cookie": []string{device.CookieHeader()}}}).Cookies()[0])
	return r
}

// verification is the committed parent confirmation for the request.
func (f *signinFixture) verification(t *testing.T, r email.VerificationSigninRequest) email.VerificationConfirmResult {
	q := identity.RecoveryQuery{CommandID: r.Confirmation.CommandID, TenantID: r.Confirmation.TenantID, UserID: "original-user", RecordID: "original-address", ActorID: identity.ActorID(r.Confirmation.Caller.Request.Subject.ID), ActorKind: r.Confirmation.Caller.Request.Subject.Kind, OperationID: "identity.email.verification-confirm"}
	recovery, err := email.NewVerificationRecovery(q)
	if err != nil {
		t.Fatal(err)
	}
	state := identity.IdentifierState{User: identity.User{ID: q.UserID, TenantID: q.TenantID, Status: identity.StatusActive, Version: 7}, AuthorityVersion: 9,
		Identifiers:   []identity.Identifier{{ID: identity.IdentifierID(q.RecordID), UserID: q.UserID, Kind: identity.IdentifierEmail, CanonicalValue: "original@example.test", Verified: true, Primary: true, Version: 2}},
		Verifications: []identity.Verification{{IdentifierID: identity.IdentifierID(q.RecordID), State: identity.VerificationVerified, VerifiedAt: f.now, Version: 3}}}
	address, err := identity.NewIdentifierProjection(identity.IdentifierProjectionSpec{TenantID: q.TenantID, UserID: q.UserID, IdentifierID: identity.IdentifierID(q.RecordID), State: state, ObservedAt: f.now, Values: identity.IdentifierValuesIncluded})
	if err != nil {
		t.Fatal(err)
	}
	return email.VerificationConfirmResult{Outcome: identity.CommitOutcomeCommitted, Recovery: recovery, Address: address}
}

// signedIn commits the parent and a fresh magic-link session bound to it.
func (f *signinFixture) signedIn(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
	t := f.t
	verification := f.verification(t, r)
	v, _ := verification.Recovery.Bindings()
	child, _ := identity.NewCommandID()
	f.child = child
	token, _ := session.NewToken(32)
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	digest, _ := token.Digest(key, string(v.TenantID))
	binding := func(s string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: s, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := session.NewMagicLinkAuthentication(session.MagicLinkAuthenticationSpec{CommandID: child, RequestCommandID: v.CommandID, CapabilityID: "original-issued-grant", IdentifierID: "original-address", IdentifierVersion: 2, VerificationVersion: 3, AuthenticatedAt: f.now, ValidUntil: f.now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	audience := f.config.Audience
	if f.sessionAudience != "" {
		audience = f.sessionAudience
	}
	csrf, _ := session.NewCSRFToken()
	csrfKey, _ := session.NewCSRFKey(1, make([]byte, 32))
	state, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: v.TenantID, SessionID: "session-a", SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithMagicLinkAndCSRF(session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: v.TenantID, UserID: v.UserID, Audience: audience, Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationMagicLink}, IssuedAt: f.now, LastActivityAt: f.now}, meta, state)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := f.config.SessionCookie.Attributes(remember, f.now, f.now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return email.VerificationSigninResult{
		Verification: verification,
		Issuance:     session.IssueResult{CommandID: child, CommitOutcome: identity.CommitOutcomeCommitted, Session: record, Token: token, Cookie: cookie},
		Recovery:     identity.RecoveryQuery{CommandID: child, TenantID: v.TenantID, UserID: v.UserID, ActorID: v.ActorID, ActorKind: v.ActorKind, RecordID: string(v.CommandID), OperationID: "identity.email.verification-signin"},
		CSRFToken:    csrf,
	}, nil
}

func (f *signinFixture) serve(t *testing.T, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := emailhttp.NewVerificationSigninHandler(f.config)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestVerificationSigninDeliversTheFreshSession(t *testing.T) {
	f := newSigninFixture(t)
	w := f.serve(t, f.request(t))
	var out emailhttp.ConfirmationResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Signin == nil || !out.Signin.SignedIn || out.Signin.SessionID != "session-a" {
		t.Fatalf("fresh sign-in not delivered: %d %s", w.Code, w.Body.String())
	}
	if f.service.calls != 1 || f.service.last.Origin != "https://tenant.example" || f.service.last.Device == "" {
		t.Fatal("the native owner did not receive the original browser custody")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity_session" || cookies[0].Value == "" || w.Header().Get("X-CSRF-Token") == "" {
		t.Fatal("the session cookie or CSRF token was not delivered once", w.Header())
	}
}

func TestVerificationSigninRefusesUnboundDelivery(t *testing.T) {
	for name, change := range map[string]func(*signinFixture, *email.VerificationSigninResult){
		"foreign audience": func(f *signinFixture, _ *email.VerificationSigninResult) {
			f.sessionAudience = "another-audience"
		},
		"session cookie drift": func(_ *signinFixture, out *email.VerificationSigninResult) { out.Issuance.Cookie.Path = "/other" },
		"no browser custody":   func(_ *signinFixture, out *email.VerificationSigninResult) { out.CSRFToken = session.CSRFToken{} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSigninFixture(t)
			f.service.result = func(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
				var out email.VerificationSigninResult
				change(f, &out)
				signed, err := f.signedIn(r)
				change(f, &signed)
				return signed, err
			}
			w := f.serve(t, f.request(t))
			if name != "no browser custody" {
				committedUndelivered(t, f, w)
				return
			}
			// A receipt without its browser custody is malformed, so none
			// of it is trusted: the outcome is unknown and only the parent
			// command from the request is returned for recovery.
			out := decodeConfirmation(t, w)
			if w.Code != http.StatusServiceUnavailable || out.Error != "unavailable" || out.CommitOutcome != "unknown" || out.CommandID != f.service.last.Confirmation.CommandID || out.CommandID == "" || out.Confirmed || out.Signin != nil || out.Address != nil || out.Recovery != nil || len(w.Result().Cookies()) != 0 || w.Result().Header.Get("X-CSRF-Token") != "" {
				t.Fatalf("a malformed receipt was trusted: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestVerificationSigninRequiresTheOriginalBrowser(t *testing.T) {
	for name, edit := range map[string]func(*http.Request){
		"no flow cookie":   func(r *http.Request) { keepCookies(r, "__Host-identity_device") },
		"no device cookie": func(r *http.Request) { keepCookies(r, "__Host-identity_flow") },
		"forged device": func(r *http.Request) {
			keepCookies(r, "__Host-identity_flow")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_device", Value: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSigninFixture(t)
			r := f.request(t)
			edit(r)
			w := f.serve(t, r)
			refusedBeforeOwner(t, w, http.StatusBadRequest, "invalid_request", f.service.calls)
		})
	}
}

func keepCookies(r *http.Request, names ...string) {
	kept := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range kept {
		for _, name := range names {
			if cookie.Name == name {
				r.AddCookie(cookie)
			}
		}
	}
}

func TestVerificationSigninPendingChallenge(t *testing.T) {
	f := newSigninFixture(t)
	f.config.MFAContinuation = true
	f.service.result = func(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
		out, err := f.signedIn(r)
		challenge, _ := identity.NewCommandID()
		signer, _ := capability.NewHMACSHA256Signer("challenge", []byte(strings.Repeat("c", 32)))
		wire, _ := capability.Issue(context.Background(), capability.Payload{Version: 1, ID: "challenge-grant", Issuer: "https://tenant.example", Tenant: "tenant-a", Subject: "original-user", Audiences: []string{"identity"}, Resource: "identity.mfa", Operation: "identity.mfa.verify", IssuedAt: f.now, NotBefore: f.now, ExpiresAt: f.now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
		proof, _ := capability.ParseProof(wire, capability.DefaultLimits())
		out.Issuance = session.IssueResult{CommandID: out.Issuance.CommandID, CommitOutcome: identity.CommitOutcomeCommitted}
		out.CSRFToken = session.CSRFToken{}
		out.Challenge = &email.VerificationMFAChallenge{ID: challenge, Method: "totp", ExpiresAt: f.now.Add(time.Minute), Proof: proof}
		return out, err
	}
	w := f.serve(t, f.request(t))
	var out emailhttp.ConfirmationResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Signin == nil || !out.Signin.ChallengeRequired || out.Signin.SignedIn || len(w.Result().Cookies()) != 0 || w.Result().Header.Get("X-MFA-Token") == "" {
		t.Fatalf("the pending challenge was not delivered without a session: %d %s", w.Code, w.Body.String())
	}
}

func TestVerificationSigninConstructorRefusesConfiguration(t *testing.T) {
	for name, change := range map[string]func(*emailhttp.VerificationSigninConfig){
		"no service":          func(c *emailhttp.VerificationSigninConfig) { c.Service = nil },
		"no confirmation":     func(c *emailhttp.VerificationSigninConfig) { c.Confirmation.Service = nil },
		"shared cookie names": func(c *emailhttp.VerificationSigninConfig) { c.SessionCookie = c.FlowCookie },
		"no audience":         func(c *emailhttp.VerificationSigninConfig) { c.Audience = "" },
		"oversized audience":  func(c *emailhttp.VerificationSigninConfig) { c.Audience = strings.Repeat("a", 257) },
		"no device keys":      func(c *emailhttp.VerificationSigninConfig) { c.Device.Keys = nil },
		"zero flow cookie":    func(c *emailhttp.VerificationSigninConfig) { c.FlowCookie = session.CookiePolicy{} },
	} {
		f := newSigninFixture(t)
		change(&f.config)
		if h, err := emailhttp.NewVerificationSigninHandler(f.config); err == nil || h != nil {
			t.Errorf("%s: configuration accepted", name)
		}
	}
}

// timedSource flips the confirmation clock past the device's lifetime once
// the rate source is consulted, as time passing between admission and the
// native call would.
type timedSource struct {
	*owner
	expired *bool
}

func (s timedSource) RegistrationVerificationRateSource(ctx context.Context, p capability.Proof, callback string, caller authorization.DecisionContext) (identity.UserID, string, time.Duration, error) {
	*s.expired = true
	return s.owner.RegistrationVerificationRateSource(ctx, p, callback, caller)
}

func TestVerificationSigninRefusesAnExpiredDevice(t *testing.T) {
	for _, during := range []string{"before the native call", "during the native call"} {
		t.Run(during, func(t *testing.T) {
			f := newSigninFixture(t)
			expired := false
			now := f.now
			f.config.Confirmation.Now = func() time.Time {
				if expired {
					return now.Add(2 * time.Hour)
				}
				return now
			}
			if during == "before the native call" {
				f.config.Confirmation.Service = timedSource{owner: f.owner, expired: &expired}
			} else {
				signed := f.service.result
				f.service.result = func(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
					out, err := signed(r)
					expired = true
					return out, err
				}
			}
			w := f.serve(t, f.request(t))
			if during == "during the native call" {
				committedUndelivered(t, f, w)
				return
			}
			// The owner never ran, so nothing committed: the handler had
			// entered, but its outcome is unknown rather than committed.
			out := decodeConfirmation(t, w)
			if w.Code != http.StatusServiceUnavailable || out.Error != "unavailable" || out.CommitOutcome != "unknown" || out.Confirmed || out.Signin != nil || out.Address != nil || f.service.calls != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatalf("an expired device reached the owner or claimed an outcome: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestVerificationSigninRefusesSpentCredentials(t *testing.T) {
	for name, spend := range map[string]func(*email.VerificationSigninResult){
		"revealed CSRF token":    func(out *email.VerificationSigninResult) { _, _ = out.CSRFToken.Reveal() },
		"revealed session token": func(out *email.VerificationSigninResult) { _, _ = out.Issuance.Token.Reveal() },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSigninFixture(t)
			f.service.result = func(r email.VerificationSigninRequest) (email.VerificationSigninResult, error) {
				out, err := f.signedIn(r)
				spend(&out)
				return out, err
			}
			w := f.serve(t, f.request(t))
			committedUndelivered(t, f, w)
		})
	}
}

func identityIssueCommitted(out email.VerificationSigninResult) session.IssueResult {
	return session.IssueResult{CommandID: out.Issuance.CommandID, CommitOutcome: identity.CommitOutcomeCommitted}
}

func sessionCSRFZero() session.CSRFToken { return session.CSRFToken{} }

// decodeConfirmation reads the response body the browser receives.
func decodeConfirmation(t *testing.T, w *httptest.ResponseRecorder) emailhttp.ConfirmationResponse {
	t.Helper()
	var out emailhttp.ConfirmationResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("undecodable response %d: %s", w.Code, w.Body.String())
	}
	return out
}

// committedUndelivered pins the ambiguous-outcome contract: the parent
// verification and the child sign-in both committed, transport refused to
// deliver the credential, and the body says so instead of reporting none.
func committedUndelivered(t *testing.T, f *signinFixture, w *httptest.ResponseRecorder) {
	t.Helper()
	out := decodeConfirmation(t, w)
	if w.Code != http.StatusServiceUnavailable || out.Error != "unavailable" || out.CommitOutcome != "committed" || !out.Confirmed || out.CommandID != f.service.last.Confirmation.CommandID || out.Address != nil {
		t.Fatalf("the committed verification was not reported undelivered: %d %s", w.Code, w.Body.String())
	}
	s := out.Signin
	if s == nil || s.CommandID != f.child || s.CommitOutcome != "committed" || s.SignedIn || s.SessionID != "" || s.ChallengeRequired || s.ChallengeID != "" || s.ChallengeMethod != "" || !s.ChallengeExpiresAt.IsZero() {
		t.Fatalf("the committed sign-in lost its outcome or kept a credential field: %s", w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 || w.Result().Header.Get("X-CSRF-Token") != "" || w.Result().Header.Get("X-MFA-Token") != "" {
		t.Fatal("a refused delivery still set a credential header")
	}
}

// refusedBeforeOwner pins a refusal before the native owner ran.
func refusedBeforeOwner(t *testing.T, w *httptest.ResponseRecorder, status int, code string, calls int) {
	t.Helper()
	out := decodeConfirmation(t, w)
	if w.Code != status || out.Error != code || out.CommitOutcome != "none" || out.Confirmed || out.CommandID != "" || out.Signin != nil || out.Address != nil || out.Recovery != nil || calls != 0 {
		t.Fatalf("status %d (want %d), calls %d: %s", w.Code, status, calls, w.Body.String())
	}
}

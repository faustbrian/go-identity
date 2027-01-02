package otphttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// issueKnobs bends one part of an otherwise valid committed sign-in.
type issueKnobs struct {
	sessionTenant, csrfTenant identity.TenantID
	csrfSession               string
	audience                  string
	resultSession             string
	metadataCommand           bool
	persistent                bool
	issuedAt                  time.Duration
	cookie                    func(*http.Cookie)
	foreignRecovery           bool
}

// knobIssuance is issuance with one invariant bent by k.
func knobIssuance(t *testing.T, c otphttp.SigninConfig, r otp.SigninRequest, k issueKnobs) otp.SigninResult {
	t.Helper()
	now := c.Now()
	command, _ := identity.NewCommandID()
	identifier, _ := identity.ParseIdentifierID("AQEBAQEBAQEBAQEBAQEBAQ")
	tenant := r.TenantID
	if k.sessionTenant != "" {
		tenant = k.sessionTenant
	}
	token, _ := session.NewToken(32)
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	digest, _ := token.Digest(key, string(tenant))
	b := func(s string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: s, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: b("global"), Tenant: b("tenant"), User: b("user"), Identifier: b("identifier"), Credential: b("credential"), SessionFamily: b("family"), Session: b("session"), Authorization: b("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	choice := session.BrowserSession
	if k.persistent {
		choice = session.PersistentSession
	}
	remember, err := session.ResolveRememberPolicy(choice, session.LifetimeConfig{Default: choice, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	metadataCommand := command
	if k.metadataCommand {
		metadataCommand, _ = identity.NewCommandID()
	}
	issued := now.Add(-k.issuedAt)
	metadata, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: metadataCommand, SendCommandID: r.SendCommandID, ChallengeID: "original-challenge", AttemptID: "AQEBAQEBAQEBAQEBAQEBAQ", IdentifierID: identifier, IdentifierKind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: issued, ValidUntil: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	csrfTenant, csrfSession := tenant, "session-a"
	if k.csrfTenant != "" {
		csrfTenant = k.csrfTenant
	}
	if k.csrfSession != "" {
		csrfSession = k.csrfSession
	}
	csrf, _ := session.NewCSRFToken()
	csrfKey, _ := session.NewCSRFKey(1, make([]byte, 32))
	state, _ := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: csrfTenant, SessionID: csrfSession, SessionVersion: 1})
	audience := c.Audience
	if k.audience != "" {
		audience = k.audience
	}
	record, err := session.NewSessionWithOTPAndCSRF(session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: tenant, UserID: "user-a", Audience: audience, Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationOTP}, IssuedAt: issued, LastActivityAt: now}, metadata, state)
	if err != nil {
		t.Fatal("record", k, err)
	}
	cookie, err := c.SessionCookie.Attributes(remember, now, issued.Add(time.Hour))
	if err != nil {
		cookie, _ = c.SessionCookie.Attributes(remember, now, now.Add(time.Hour))
	}
	if k.cookie != nil {
		k.cookie(&cookie)
	}
	send := r.SendCommandID
	if k.foreignRecovery {
		send, _ = identity.NewCommandID()
	}
	recovery, err := otp.NewSigninRecovery(otp.SigninRecoveryBindings{SendCommandID: send, Attempt: otp.AttemptRecoveryIdentity{CommandID: command, TenantID: r.TenantID, AttemptID: "AQEBAQEBAQEBAQEBAQEBAQ", Fingerprint: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI", FingerprintKeyVersion: 1}, ExpectedVersion: 1, DigestKeyVersion: 1, ScopeDigest: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	sid := "session-a"
	if k.resultSession != "" {
		sid = k.resultSession
	}
	return otp.SigninResult{SessionID: sid, Issuance: session.IssueResult{CommandID: command, CommitOutcome: identity.CommitOutcomeCommitted, Session: record, Token: token, Cookie: cookie}, CSRFToken: csrf, Recovery: recovery}
}

// signinOutcome is one exact sign-in response.
type signinOutcome struct {
	status   int
	code     string
	outcome  string
	signedIn bool
}

func serveSignin(t *testing.T, c otphttp.SigninConfig, r *http.Request) (signinOutcome, otphttp.SigninResponse, http.Header) {
	t.Helper()
	h, err := otphttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out otphttp.SigninResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("non-JSON sign-in response", w.Code, w.Body.String())
	}
	if !out.SignedIn && (len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "") {
		t.Fatal("a refused sign-in delivered credentials")
	}
	return signinOutcome{w.Code, out.Error, out.CommitOutcome, out.SignedIn}, out, w.Header()
}

func TestSigninConstructorAdmitsItsExactBounds(t *testing.T) {
	for name, edit := range map[string]func(*otphttp.SigninConfig){
		"1ms deadline":      func(c *otphttp.SigninConfig) { c.MaximumDuration = time.Millisecond },
		"30s deadline":      func(c *otphttp.SigninConfig) { c.MaximumDuration = 30 * time.Second },
		"256-byte audience": func(c *otphttp.SigninConfig) { c.Audience = strings.Repeat("a", 256) },
	} {
		c, _, _ := fixture(t)
		edit(&c)
		if h, err := otphttp.NewSigninHandler(c); h == nil || err != nil {
			t.Fatal("a configuration on its exact bound was refused", name, err)
		}
	}
}

func TestSigninTransportRefusalsCarryOnlyTheirOwnHeaders(t *testing.T) {
	rows := []struct {
		name string
		edit func(*http.Request)
		want signinOutcome
	}{
		{"query alone", func(r *http.Request) { r.URL.RawQuery = "a=b"; r.RequestURI = r.URL.RequestURI() }, signinOutcome{400, "invalid_request", "none", false}},
		{"empty query marker alone", func(r *http.Request) { r.URL.ForceQuery = true; r.RequestURI = r.URL.RequestURI() }, signinOutcome{400, "invalid_request", "none", false}},
		{"trailer alone", func(r *http.Request) { r.Trailer = http.Header{"X-Late": nil} }, signinOutcome{400, "invalid_request", "none", false}},
		{"path", func(r *http.Request) { r.URL.Path = "/v1/otp/other" }, signinOutcome{404, "not_found", "none", false}},
		{"public host", func(r *http.Request) { r.Host = "login.example" }, signinOutcome{421, "misdirected_request", "none", false}},
	}
	for _, row := range rows {
		c, owner, body := fixture(t)
		c.Network.PublicHosts = []string{"login.example"}
		r := request(body)
		row.edit(r)
		got, _, header := serveSignin(t, c, r)
		if got != row.want || header.Get("Allow") != "" || header.Get("Retry-After") != "" || owner.sources != 0 || owner.attempts != 0 {
			t.Fatal("a transport refusal was not exact", row.name, got, header)
		}
	}
}

// cancellingReader cancels the request while its body is read and then
// fails with an ordinary read error, not a context error.
type cancellingReader struct{ cancel context.CancelFunc }

func (b cancellingReader) Read([]byte) (int, error) {
	b.cancel()
	return 0, io.ErrUnexpectedEOF
}

func TestSigninCancellationDuringDecodeIsUnavailable(t *testing.T) {
	c, owner, body := fixture(t)
	r := request(body)
	ctx, cancel := context.WithCancel(r.Context())
	t.Cleanup(cancel)
	r = r.WithContext(ctx)
	r.Body = io.NopCloser(cancellingReader{cancel})
	got, _, _ := serveSignin(t, c, r)
	if got != (signinOutcome{503, "unavailable", "none", false}) || owner.attempts != 0 {
		t.Fatal("a cancelled body read was not unavailable", got)
	}
}

func TestSigninCaptchaAdmitsItsLongestToken(t *testing.T) {
	c, native, body := fixture(t)
	c.Network.Limits.MaximumBodyBytes, c.Network.Limits.MaximumDecodedBytes = 16384, 16384
	selected := &captchaSigninOwner{owner: native}
	c.Captcha = selected
	native.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) { return issuance(t, c, r), nil }
	token := strings.Repeat("t", 8192)
	got, _, _ := serveSignin(t, c, request(strings.TrimSuffix(body, "}")+`,"captchaToken":"`+token+`"}`))
	if got != (signinOutcome{200, "", "committed", true}) || selected.token != token || native.attempts != 1 {
		t.Fatal("the longest CAPTCHA token was refused", got)
	}
}

// sourceOwner resolves the original source with a chosen answer.
type sourceOwner struct {
	*owner
	answer func(context.Context, otp.SigninSourceRequest) (otp.SigninSource, error)
}

func (s *sourceOwner) ResolveSigninSource(ctx context.Context, r otp.SigninSourceRequest) (otp.SigninSource, error) {
	s.sources++
	return s.answer(ctx, r)
}

func TestSigninRefusesAnUnprovenOriginalSource(t *testing.T) {
	source := func(tenant identity.TenantID, r otp.SigninSourceRequest) otp.SigninSource {
		d, _ := otp.NewDestinationInput("original@example.invalid")
		s, err := otp.NewSigninSource(otp.SigninSourceBindings{TenantID: tenant, SendCommandID: r.SendCommandID, Channel: otp.ChannelEmail, Destination: d})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	rows := map[string]func(*sourceOwner) func(context.Context, otp.SigninSourceRequest) (otp.SigninSource, error){
		"source beside an error": func(*sourceOwner) func(context.Context, otp.SigninSourceRequest) (otp.SigninSource, error) {
			return func(_ context.Context, r otp.SigninSourceRequest) (otp.SigninSource, error) {
				return source(r.TenantID, r), errors.New("owner outage")
			}
		},
		"foreign tenant": func(*sourceOwner) func(context.Context, otp.SigninSourceRequest) (otp.SigninSource, error) {
			return func(_ context.Context, r otp.SigninSourceRequest) (otp.SigninSource, error) {
				return source("tenant-b", r), nil
			}
		},
	}
	for name, answer := range rows {
		c, native, body := fixture(t)
		native.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) { return issuance(t, c, r), nil }
		owner := &sourceOwner{owner: native}
		owner.answer = answer(owner)
		c.Source = owner
		got, _, _ := serveSignin(t, c, request(body))
		if got != (signinOutcome{503, "unavailable", "none", false}) || native.attempts != 0 {
			t.Fatal("an unproven original source was admitted", name, got)
		}
	}
	c, native, body := fixture(t)
	native.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) { return issuance(t, c, r), nil }
	r := request(body)
	ctx, cancel := context.WithCancel(r.Context())
	t.Cleanup(cancel)
	owner := &sourceOwner{owner: native, answer: func(_ context.Context, sr otp.SigninSourceRequest) (otp.SigninSource, error) {
		cancel()
		return source(sr.TenantID, sr), nil
	}}
	c.Source = owner
	got, _, _ := serveSignin(t, c, r.WithContext(ctx))
	if got.status != 503 || got.signedIn || native.attempts != 0 {
		t.Fatal("a source resolved after cancellation was admitted", got)
	}
}

func TestSigninRefusesAResultBentFromItsOriginal(t *testing.T) {
	persistentLife := func(edit func(*http.Cookie)) issueKnobs { return issueKnobs{persistent: true, cookie: edit} }
	rows := map[string]issueKnobs{
		"foreign recovery":        {foreignRecovery: true},
		"session audience":        {audience: "other-service"},
		"authentication command":  {metadataCommand: true},
		"cookie name":             {cookie: func(c *http.Cookie) { c.Name = "__Host-other" }},
		"browser cookie max age":  {cookie: func(c *http.Cookie) { c.MaxAge = 60 }},
		"browser cookie expiry":   {cookie: func(c *http.Cookie) { c.Expires = time.Now().Add(time.Minute) }},
		"persistent no max age":   persistentLife(func(c *http.Cookie) { c.MaxAge = 0 }),
		"persistent no expiry":    persistentLife(func(c *http.Cookie) { c.Expires = time.Time{} }),
		"expiring cookie no name": {issuedAt: time.Hour - 500*time.Millisecond, cookie: func(c *http.Cookie) { *c = http.Cookie{Secure: true, HttpOnly: true} }},
	}
	for name, knobs := range rows {
		c, native, body := fixture(t)
		native.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
			return knobIssuance(t, c, r, knobs), nil
		}
		got, out, _ := serveSignin(t, c, request(body))
		if got.status != 503 || got.code != "unavailable" || got.signedIn || out.SessionID != "" || native.attempts != 1 {
			t.Fatal("a bent sign-in result was admitted", name, got)
		}
		if name == "foreign recovery" && out.Recovery != nil {
			t.Fatal("a foreign recovery was projected")
		}
	}
	c, native, body := fixture(t)
	native.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
		return knobIssuance(t, c, r, issueKnobs{persistent: true}), nil
	}
	if got, _, _ := serveSignin(t, c, request(body)); got != (signinOutcome{200, "", "committed", true}) {
		t.Fatal("a valid persistent sign-in was refused", got)
	}
}

func TestSigninPendingNeedsItsRecoveryAndNoRetryHint(t *testing.T) {
	c, native, body := fixture(t)
	native.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
		out := issuance(t, c, r)
		out.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
		return out, nil
	}
	got, out, header := serveSignin(t, c, request(body))
	if got != (signinOutcome{202, "unknown", "unknown", false}) || out.Recovery == nil || header.Get("Retry-After") != "" {
		t.Fatal("an unknown sign-in was not pending without a retry hint", got, header.Get("Retry-After"))
	}
	native.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
		out := knobIssuance(t, c, r, issueKnobs{foreignRecovery: true})
		out.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
		return out, nil
	}
	got, out, _ = serveSignin(t, c, request(body))
	if got != (signinOutcome{503, "unavailable", "unknown", false}) || out.Recovery != nil {
		t.Fatal("an unknown sign-in without its own recovery was pending", got)
	}
}

func TestSigninMissingFlowCookieIsRefusedBeforeTheBody(t *testing.T) {
	c, owner, body := fixture(t)
	r := request(body)
	r.Header.Del("Cookie")
	ctx, cancel := context.WithCancel(r.Context())
	t.Cleanup(cancel)
	r = r.WithContext(ctx)
	r.Body = io.NopCloser(cancellingReader{cancel})
	got, _, _ := serveSignin(t, c, r)
	if got != (signinOutcome{400, "invalid_request", "none", false}) || owner.attempts != 0 {
		t.Fatal("a request without its flow cookie read the body first", got)
	}
}

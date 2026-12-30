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
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// coverageCaptcha is a CAPTCHA owner distinct from the configured service.
type coverageCaptcha struct {
	calls int
}

func (c *coverageCaptcha) SigninWithCaptcha(
	context.Context,
	otp.SigninRequest,
	[]byte,
) (otp.SigninResult, error) {
	c.calls++
	return otp.SigninResult{}, errors.New("must not run")
}

// signinReply is the exact public signin envelope.
func signinReply(t *testing.T, w *httptest.ResponseRecorder) otphttp.SigninResponse {
	t.Helper()
	var out otphttp.SigninResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("non-JSON signin response", w.Code, w.Body.String())
	}
	if out.SignedIn != (w.Header().Get("X-CSRF-Token") != "") ||
		out.SignedIn != (len(w.Result().Cookies()) == 1) ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("signin response credentials disagree with its body", w.Code, out)
	}
	return out
}

func TestSigninCoverageConstructorRefusals(t *testing.T) {
	nilCaptcha := (*coverageCaptcha)(nil)
	rows := []struct {
		name  string
		phone bool
		edit  func(*otphttp.SigninConfig)
	}{
		{
			"nil captcha",
			false,
			func(c *otphttp.SigninConfig) {
				c.Captcha = nilCaptcha
			},
		},
		{
			"foreign phone captcha",
			true,
			func(c *otphttp.SigninConfig) {
				c.Captcha = &coverageCaptcha{}
			},
		},
		{
			"no tenant hosts",
			false,
			func(c *otphttp.SigninConfig) {
				c.Network.TenantHosts = nil
			},
		},
		{
			"no origin",
			false,
			func(c *otphttp.SigninConfig) {
				c.Origin = ""
			},
		},
		{
			"foreign flow cookie",
			false,
			func(c *otphttp.SigninConfig) {
				c.FlowCookie, _ = session.NewCookiePolicy(
					session.CookieConfig{
						Name:     "__Host-other_flow",
						SameSite: http.SameSiteLaxMode,
					},
				)
			},
		},
		{
			"session cookie is flow cookie",
			false,
			func(c *otphttp.SigninConfig) {
				c.SessionCookie = c.FlowCookie
			},
		},
		{
			"no actor",
			false,
			func(c *otphttp.SigninConfig) {
				c.ActorID = ""
			},
		},
		{
			"long audience",
			false,
			func(c *otphttp.SigninConfig) {
				c.Audience = strings.Repeat("a", 257)
			},
		},
	}
	for _, row := range rows {
		c, _, _ := fixture(t)
		row.edit(&c)
		factory := otphttp.NewSigninHandler
		if row.phone {
			factory = otphttp.NewPhoneSigninHandler
		}
		if h, err := factory(c); h != nil || err == nil {
			t.Fatal("incomplete signin configuration was admitted", row.name)
		}
		if !row.phone {
			if _, err := otphttp.NewSigninFeature(c); err == nil {
				t.Fatal("incomplete signin feature was selected", row.name)
			}
		}
	}
}

// cancelOnRead cancels the request when the body is read, then fails the read.
type cancelOnRead struct {
	cancel context.CancelFunc
}

func (r cancelOnRead) Read([]byte) (int, error) {
	r.cancel()
	return 0, context.Canceled
}

func TestSigninCoverageRefusesMalformedInput(t *testing.T) {
	command, _ := identity.NewCommandID()
	rows := []struct {
		name   string
		body   string
		edit   func(*http.Request)
		status int
		code   string
	}{
		{
			"idempotency key",
			"",
			func(r *http.Request) {
				r.Header.Set("Idempotency-Key", "forbidden")
			},
			400,
			"invalid_request",
		},
		{"malformed JSON", `[`, nil, 400, "invalid_request"},
		{
			"null code",
			`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"` +
				string(command) +
				`","code":null}`,
			nil,
			400,
			"invalid_request",
		},
		{
			"other field",
			`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"` +
				string(command) +
				`","other":"123456"}`,
			nil,
			400,
			"invalid_request",
		},
		{
			"bad flow",
			`{"flowID":"not a flow","sendCommandID":"` +
				string(command) +
				`","code":"123456"}`,
			nil,
			400,
			"invalid_request",
		},
		{
			"bad command",
			`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"not-a-command","code":"123456"}`,
			nil,
			400,
			"invalid_request",
		},
		{
			"empty code",
			`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"` +
				string(command) +
				`","code":""}`,
			nil,
			400,
			"invalid_request",
		},
	}
	for _, row := range rows {
		c, s, body := fixture(t)
		if row.body != "" {
			body = row.body
		}
		h, err := otphttp.NewSigninHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		r := request(body)
		if row.edit != nil {
			row.edit(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		out := signinReply(t, w)
		if w.Code != row.status ||
			out.Error != row.code ||
			out.CommitOutcome != "none" ||
			out.CommandID != "" ||
			s.sources != 0 ||
			s.attempts != 0 {
			t.Fatal(
				"malformed signin input was not refused exactly",
				row.name,
				w.Code,
				out,
			)
		}
	}
	// A body read that fails because the request ended is an outage, not
	// invalid input.
	c, s, body := fixture(t)
	h, err := otphttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := request(body)
	ctx, cancel := context.WithCancel(r.Context())
	r = r.WithContext(ctx)
	r.Body = io.NopCloser(cancelOnRead{cancel})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if out := signinReply(t, w); w.Code != http.StatusServiceUnavailable ||
		out.Error != "unavailable" ||
		out.CommitOutcome != "none" ||
		s.sources != 0 {
		t.Fatal("a canceled body read was not an outage", w.Code, out)
	}
}

func TestSigninCoverageRefusesMalformedCaptchaToken(t *testing.T) {
	c, s, _ := fixture(t)
	captcha := &coverageCaptcha{}
	c.Captcha = captcha
	h, err := otphttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	command, _ := identity.NewCommandID()
	for _, token := range []string{`""`, `1`, `"` + strings.Repeat("a", 8193) + `"`} {
		c.Network.Limits.MaximumBodyBytes = 16384
		body := `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"` +
			string(command) +
			`","code":"123456","captchaToken":` +
			token +
			`}`
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body))
		if out := signinReply(t, w); w.Code != 400 ||
			out.Error != "invalid_request" ||
			out.CommitOutcome != "none" ||
			s.sources != 0 ||
			captcha.calls != 0 {
			t.Fatal("a malformed CAPTCHA token was admitted", token, w.Code, out)
		}
	}
}

func TestSigninCoverageReportsOwnerOutcomesExactly(t *testing.T) {
	rows := []struct {
		name    string
		edit    func(*otp.SigninResult, context.CancelFunc)
		now     bool
		status  int
		code    string
		outcome string
		retry   string
	}{
		{
			"in progress",
			func(r *otp.SigninResult, _ context.CancelFunc) {
				r.Issuance.CommitOutcome, r.Issuance.RetryAfter = identity.CommitOutcomeInProgress, 1500*
					time.Millisecond
			},
			false,
			202,
			"in_progress",
			"in_progress",
			"2",
		},
		{
			"invalid outcome",
			func(r *otp.SigninResult, _ context.CancelFunc) {
				r.Issuance.CommitOutcome = identity.CommitOutcomeInvalid
			},
			false,
			503,
			"unavailable",
			"unknown",
			"",
		},
		{
			"spent bearer",
			func(r *otp.SigninResult, _ context.CancelFunc) {
				_, _ = r.Issuance.Token.Reveal()
			},
			false,
			503,
			"unavailable",
			"committed",
			"",
		},
		{"canceled before delivery", nil, true, 503, "unavailable", "committed", ""},
	}
	for _, row := range rows {
		c, s, body := fixture(t)
		r := request(body)
		ctx, cancel := context.WithCancel(r.Context())
		issuer := c
		t.Cleanup(cancel)
		r = r.WithContext(ctx)
		if row.now {
			// The delivery clock is read after every owner and cancellation
			// check but the last; the request ends right there.
			now := c.Now
			c.Now = func() time.Time {
				cancel()
				return now()
			}
		}
		var issued otp.SigninResult
		s.result = func(
			_ context.Context,
			request otp.SigninRequest,
		) (otp.SigninResult, error) {
			issued = issuance(t, issuer, request)
			if row.edit != nil {
				row.edit(&issued, cancel)
			}
			return issued, nil
		}
		h, err := otphttp.NewSigninHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		out := signinReply(t, w)
		if w.Code != row.status ||
			out.Error != row.code ||
			out.CommitOutcome != row.outcome ||
			out.CommandID != issued.Issuance.CommandID ||
			out.Recovery == nil ||
			out.SignedIn ||
			w.Header().Get("Retry-After") != row.retry ||
			s.attempts != 1 {
			t.Fatal(
				"signin did not report the owner outcome exactly",
				row.name,
				w.Code,
				out,
				w.Header().Get("Retry-After"),
			)
		}
	}
}

// expiringIssuance is issuance with its session issued and last active at
// the given offsets before now, so the delivery checks judge its lifetime.
func expiringIssuance(
	t *testing.T,
	c otphttp.SigninConfig,
	r otp.SigninRequest,
	issued, active time.Duration,
) otp.SigninResult {
	t.Helper()
	at := c.Now
	c.Now = func() time.Time {
		return at().Add(-issued)
	}
	out := issuance(t, c, r)
	spec, err := out.Issuance.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := out.Issuance.Session.OTPAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.LastActivityAt = at().Add(-active)
	metadata.AuthenticatedAt, metadata.ValidUntil = spec.IssuedAt, at().Add(time.Minute)
	otpAuth, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec(metadata))
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithOTPAndCSRF(
		spec,
		otpAuth,
		out.Issuance.Session.CSRFState(),
	)
	if err != nil {
		t.Fatal(err)
	}
	out.Issuance.Session = record
	return out
}

func TestSigninCoverageNeverDeliversAnExpiredSession(t *testing.T) {
	for _, row := range []struct {
		name           string
		issued, active time.Duration
	}{
		{"past absolute lifetime", time.Hour + 5*time.Second, 10 * time.Second},
		{"past idle lifetime", 40 * time.Minute, 35 * time.Minute},
	} {
		c, s, body := fixture(t)
		s.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
			return expiringIssuance(t, c, r, row.issued, row.active), nil
		}
		h, err := otphttp.NewSigninHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body))
		if out := signinReply(t, w); w.Code != http.StatusServiceUnavailable ||
			out.Error != "unavailable" ||
			out.CommitOutcome != "committed" ||
			out.SignedIn ||
			out.SessionID != "" {
			t.Fatal("an expired session was delivered", row.name, w.Code, out)
		}
	}
}

func TestSigninCoverageStateRefusesExport(t *testing.T) {
	out, attempted := otphttp.SigninState{}.Attempt()
	if attempted || out != (otphttp.SigninResponse{CommitOutcome: "none"}) {
		t.Fatal("an empty signin state claimed an attempt", out, attempted)
	}
	if data, err := (otphttp.SigninState{}).MarshalText(); data != nil || !errors.Is(err, otp.ErrSensitiveSerialization) {
		t.Fatal("signin state text-serialized")
	}
	c, _, _ := fixture(t)
	h, err := otphttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := h.(interface {
		WithOperationMiddleware([]identityhttp.MiddlewareDescriptor) (http.Handler, error)
	}).WithOperationMiddleware([]identityhttp.MiddlewareDescriptor{{}})
	if bound != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid middleware descriptor bound signin", err)
	}
}

// mfaSigninHandler builds the phone signin route with a fresh TOTP
// continuation result and the given middleware.
func mfaSigninHandler(
	t *testing.T,
	edit func(*otphttp.SigninConfig, *phoneMFAOwner),
	middleware ...identityhttp.MiddlewareDescriptor,
) (http.Handler, *http.Request, *phoneMFAOwner) {
	t.Helper()
	c, _, body := fixture(t)
	owner := &phoneMFAOwner{
		phoneSigninOwner: phoneSigninOwner{
			t:       t,
			config:  c,
			channel: otp.ChannelSMS,
			kind:    identity.IdentifierPhone,
		},
	}
	c.Service, c.Source, c.MFAContinuation = owner, owner, true
	if edit != nil {
		edit(&c, owner)
	}
	h, err := otphttp.NewPhoneSigninHandlerWithMiddleware(c, middleware)
	if err != nil {
		t.Fatal(err)
	}
	r := request(body)
	r.URL.Path = "/v1/phone/signin"
	r.RequestURI = r.URL.RequestURI()
	return h, r, owner
}

func TestSigninCoverageChallengeClockFailuresWithdrawProof(t *testing.T) {
	for _, mode := range []string{"zero clock", "panicking clock"} {
		h, r, owner := mfaSigninHandler(
			t,
			func(c *otphttp.SigninConfig, o *phoneMFAOwner) {
				base := c.Now
				calls := 0
				c.Now = func() time.Time {
					if o.attempts == 0 {
						return base()
					}
					calls++
					switch {
					case mode == "zero clock":
						return time.Time{}
					case calls > 1:
						panic("clock failure")
					}
					return base()
				}
			},
		)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		out := signinReply(t, w)
		if w.Code != http.StatusServiceUnavailable ||
			out.Error != "unavailable" ||
			out.ChallengeRequired ||
			out.ChallengeID != "" ||
			w.Header().Get("X-MFA-Token") != "" ||
			out.CommitOutcome != "committed" ||
			owner.attempts != 1 {
			t.Fatal("a failing challenge clock delivered proof", mode, w.Code, out)
		}
	}
}

// statusRewriter commits a status other than the one the handler chose.
type statusRewriter struct {
	http.ResponseWriter
	status int
}

func (w statusRewriter) WriteHeader(int) {
	w.ResponseWriter.WriteHeader(w.status)
}

// silentWriter drops every write, so the handler returns uncommitted.
type silentWriter struct {
	http.ResponseWriter
}

func (silentWriter) WriteHeader(int) {}

func (silentWriter) Write(b []byte) (int, error) {
	return len(b), nil
}

func TestSigninCoverageChallengeNeverSurvivesAnotherCommit(t *testing.T) {
	rewrite := hook(
		identityhttp.MiddlewareBeforeHandler,
		func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			next.ServeHTTP(statusRewriter{w, http.StatusCreated}, r)
		},
	)
	h, r, owner := mfaSigninHandler(t, nil, rewrite)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	out := signinReply(t, w)
	if w.Code != http.StatusCreated ||
		out.ChallengeRequired ||
		out.ChallengeID != "" ||
		out.Error != "unavailable" ||
		w.Header().Get("X-MFA-Token") != "" ||
		owner.wire == "" {
		t.Fatal("a rewritten commit status delivered the challenge proof", w.Code, out)
	}
	silent := hook(
		identityhttp.MiddlewareBeforeHandler,
		func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			next.ServeHTTP(silentWriter{w}, r)
		},
	)
	h, r, owner = mfaSigninHandler(t, nil, silent)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Body.Len() != 0 ||
		w.Header().Get("X-MFA-Token") != "" ||
		w.Header().Get("Cache-Control") != "no-store" ||
		owner.attempts != 1 {
		t.Fatal(
			"an uncommitted handler return delivered the challenge proof",
			w.Code,
			w.Body.String(),
		)
	}
}

// flushRecorder adds the error-returning flush and ReadFrom to a recorder.
type flushRecorder struct {
	*httptest.ResponseRecorder
	flushes, reads int
}

func (f *flushRecorder) FlushError() error {
	f.flushes++
	f.ResponseRecorder.Flush()
	return nil
}

func (f *flushRecorder) ReadFrom(r io.Reader) (int64, error) {
	f.reads++
	return io.Copy(f.ResponseRecorder, r)
}

func TestSigninCoverageLateFlushesKeepTheCommittedCredentials(t *testing.T) {
	late := hook(
		identityhttp.MiddlewareBeforeHandler,
		func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			next.ServeHTTP(w, r)
			w.(http.Flusher).Flush()
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Error(err)
			}
			if _, err := w.(io.ReaderFrom).ReadFrom(strings.NewReader("")); err != nil {
				t.Error(err)
			}
		},
	)
	c, s, body := fixture(t)
	s.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
		return issuance(t, c, r), nil
	}
	h, err := otphttp.NewSigninHandlerWithMiddleware(
		c,
		[]identityhttp.MiddlewareDescriptor{late},
	)
	if err != nil {
		t.Fatal(err)
	}
	f := &flushRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(f, request(body))
	out := signinReply(t, f.ResponseRecorder)
	if f.Code != 200 ||
		!out.SignedIn ||
		out.CommitOutcome != "committed" ||
		f.flushes != 1 ||
		!f.Flushed ||
		f.reads != 1 ||
		len(f.Header().Values("Set-Cookie")) != 1 ||
		len(f.Header().Values("X-CSRF-Token")) != 1 {
		t.Fatal(
			"late flushes changed the committed signin delivery",
			f.Code,
			out,
			f.flushes,
			f.reads,
		)
	}
}

func TestSigninCoverageMoreRefusals(t *testing.T) {
	for name, edit := range map[string]func(
		*otphttp.SigninConfig,
	){
		"no service": func(c *otphttp.SigninConfig) {
			c.Service = nil
		},
		"no clock": func(c *otphttp.SigninConfig) {
			c.Now = nil
		},
		"no deadline": func(c *otphttp.SigninConfig) {
			c.MaximumDuration = 0
		},
		"no audience": func(c *otphttp.SigninConfig) {
			c.Audience = ""
		},
		"email mfa": func(c *otphttp.SigninConfig) {
			c.MFAContinuation = true
		},
	} {
		c, _, _ := fixture(t)
		edit(&c)
		if h, err := otphttp.NewSigninHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete signin configuration was admitted", name, err)
		}
	}
	c, s, body := fixture(t)
	if h, err := otphttp.NewSigninHandlerWithMiddleware(
		c,
		[]identityhttp.MiddlewareDescriptor{{}},
	); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid middleware descriptor built signin", err)
	}
	h, err := otphttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(
		*http.Request,
	){
		"plain http": func(r *http.Request) {
			r.TLS = nil
		},
		"malformed flow possession": func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(
				&http.Cookie{
					Name:  "__Host-identity_flow",
					Value: strings.Repeat("A", 42) + "B",
				},
			)
		},
	} {
		r := request(body)
		edit(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if out := signinReply(t, w); w.Code != 400 ||
			out.Error != "invalid_request" ||
			out.CommitOutcome != "none" ||
			s.sources != 0 {
			t.Fatal("malformed signin transport was admitted", name, w.Code, out)
		}
	}
}

// invalidMFAOwner returns a fresh continuation result the native validator
// refuses, beside an otherwise committed original command.
type invalidMFAOwner struct {
	*phoneMFAOwner
}

func (o invalidMFAOwner) Signin(
	ctx context.Context,
	r otp.SigninRequest,
) (otp.SigninResult, error) {
	out, err := o.phoneMFAOwner.Signin(ctx, r)
	out.Issuance.DeliveryValidUntil = o.config.Now()
	return out, err
}

func TestSigninCoverageInvalidContinuationDeliversNoProof(t *testing.T) {
	c, _, body := fixture(t)
	owner := invalidMFAOwner{
		&phoneMFAOwner{
			phoneSigninOwner: phoneSigninOwner{
				t:       t,
				config:  c,
				channel: otp.ChannelSMS,
				kind:    identity.IdentifierPhone,
			},
		},
	}
	c.Service, c.Source, c.MFAContinuation = owner, owner, true
	h, err := otphttp.NewPhoneSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := request(body)
	r.URL.Path = "/v1/phone/signin"
	r.RequestURI = r.URL.RequestURI()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if out := signinReply(t, w); w.Code != http.StatusServiceUnavailable ||
		out.Error != "unavailable" ||
		out.ChallengeRequired ||
		w.Header().Get("X-MFA-Token") != "" ||
		out.CommitOutcome != "committed" ||
		owner.attempts != 1 {
		t.Fatal("an invalid continuation delivered proof", w.Code, out)
	}
}

func TestSigninCoverageLateFlushOnAPlainWriter(t *testing.T) {
	late := hook(
		identityhttp.MiddlewareBeforeHandler,
		func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			next.ServeHTTP(w, r)
			w.(http.Flusher).Flush()
		},
	)
	c, s, body := fixture(t)
	s.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
		return issuance(t, c, r), nil
	}
	h, err := otphttp.NewSigninHandlerWithMiddleware(
		c,
		[]identityhttp.MiddlewareDescriptor{late},
	)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	if out := signinReply(t, w); w.Code != 200 ||
		!out.SignedIn ||
		!w.Flushed ||
		len(w.Header().Values("Set-Cookie")) != 1 {
		t.Fatal("a late flush changed the committed signin delivery", w.Code, out)
	}
}

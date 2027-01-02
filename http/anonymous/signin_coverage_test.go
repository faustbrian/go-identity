package anonymoushttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	identityhttp "github.com/faustbrian/go-identity/http"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	"github.com/faustbrian/go-identity/session"
)

// sourceOwner is the signin double with a programmable rate source. Once
// the source is read, advance moves the trusted clock after skip reads.
type sourceOwner struct {
	*signinOwner
	sourceErr error
	onSource  func()
}

func (s *sourceOwner) SigninRateSource(ctx context.Context, r anonymous.SigninRequest) (string, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded source")
	}
	s.reads++
	if s.onSource != nil {
		s.onSource()
	}
	if s.sourceErr != nil {
		return "", s.sourceErr
	}
	return "authenticated-native-original-flow", nil
}

// steppedClock returns base until armed, then base for skip more reads and
// base+jump after that.
type steppedClock struct {
	base  time.Time
	jump  time.Duration
	armed atomic.Bool
	reads atomic.Int32
	skip  int32
}

func (c *steppedClock) now() time.Time {
	if !c.armed.Load() || c.reads.Add(1) <= c.skip {
		return c.base
	}
	return c.base.Add(c.jump)
}

type signinReply struct {
	status int
	out    anonymoushttp.SigninResponse
	header http.Header
}

func serveSigninCoverage(t *testing.T, c anonymoushttp.SigninConfig, r *http.Request) signinReply {
	t.Helper()
	h, err := anonymoushttp.NewSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out anonymoushttp.SigninResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("non-JSON signin response", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("signin response lost its protection", w.Code)
	}
	if !out.SignedIn && (w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "") {
		t.Fatal("a refused signin delivered credentials", w.Code)
	}
	return signinReply{w.Code, out, w.Header()}
}

func signinRecovery(t *testing.T, c anonymoushttp.SigninConfig, tenant identity.TenantID, actor identity.ActorID) (identity.CommandID, anonymous.SigninRecovery) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := anonymous.NewSigninRecovery(identity.RecoveryQuery{CommandID: id, TenantID: tenant, AnonymousFlowID: "AQEBAQEBAQEBAQEBAQEBAQ", ActorID: actor, ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.anonymous.signin"}, "AQEBAQEBAQEBAQEBAQEBAQ")
	if err != nil {
		t.Fatal(err)
	}
	return id, recovery
}

func TestSigninConstructorRefusesIncompleteConfiguration(t *testing.T) {
	c, owner, _ := signinFixture(t)
	var typedNil *signinOwner
	for name, edit := range map[string]func(*anonymoushttp.SigninConfig){
		"nil service":         func(c *anonymoushttp.SigninConfig) { c.Service = nil },
		"typed nil service":   func(c *anonymoushttp.SigninConfig) { c.Service = typedNil },
		"no rate":             func(c *anonymoushttp.SigninConfig) { c.Rate = nil },
		"no clock":            func(c *anonymoushttp.SigninConfig) { c.Now = nil },
		"no duration":         func(c *anonymoushttp.SigninConfig) { c.MaximumDuration = 0 },
		"long duration":       func(c *anonymoushttp.SigninConfig) { c.MaximumDuration = 31 * time.Second },
		"no revision":         func(c *anonymoushttp.SigninConfig) { c.PolicyRevision = 0 },
		"empty actor":         func(c *anonymoushttp.SigninConfig) { c.ActorID = "" },
		"long actor":          func(c *anonymoushttp.SigninConfig) { c.ActorID = identity.ActorID(strings.Repeat("a", 129)) },
		"spaced actor":        func(c *anonymoushttp.SigninConfig) { c.ActorID = "public ingress" },
		"empty audience":      func(c *anonymoushttp.SigninConfig) { c.Audience = "" },
		"long audience":       func(c *anonymoushttp.SigninConfig) { c.Audience = strings.Repeat("a", 257) },
		"lifetime":            func(c *anonymoushttp.SigninConfig) { c.Lifetime = session.LifetimeConfig{} },
		"flow cookie":         func(c *anonymoushttp.SigninConfig) { c.FlowCookie = c.SessionCookie },
		"no flow cookie":      func(c *anonymoushttp.SigninConfig) { c.FlowCookie = session.CookiePolicy{} },
		"no session cookie":   func(c *anonymoushttp.SigninConfig) { c.SessionCookie = session.CookiePolicy{} },
		"session is the flow": func(c *anonymoushttp.SigninConfig) { c.SessionCookie = c.FlowCookie },
		"session is a device": func(c *anonymoushttp.SigninConfig) { c.SessionCookie = c.Device.Cookie },
		"device":              func(c *anonymoushttp.SigninConfig) { c.Device = session.BrowserDeviceConfig{} },
		"network":             func(c *anonymoushttp.SigninConfig) { c.Network.TenantHosts = nil },
		"origin":              func(c *anonymoushttp.SigninConfig) { c.Origin = "" },
	} {
		bad := c
		edit(&bad)
		if h, err := anonymoushttp.NewSigninHandler(bad); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete signin configuration was accepted", name, err)
		}
	}
	// A non-pointer owner value is not nil, so the handler accepts it.
	good := c
	good.Service = struct{ anonymoushttp.SigninService }{owner}
	if h, err := anonymoushttp.NewSigninHandler(good); h == nil || err != nil {
		t.Fatal("a value owner was refused", err)
	}
}

func TestSigninDecodeRefusesMalformedRequests(t *testing.T) {
	type row struct {
		name   string
		edit   func(*http.Request) *http.Request
		status int
		code   string
	}
	body := func(text string) func(*http.Request) *http.Request {
		return func(r *http.Request) *http.Request { return replaceBody(r, text) }
	}
	rows := []row{
		{"path", func(r *http.Request) *http.Request { r.URL.Path = "/v1/anonymous/other"; return r }, 404, "not_found"},
		{"escaped path", func(r *http.Request) *http.Request { r.URL.RawPath = "/v1/anonymous/sign%69n"; return r }, 404, "not_found"},
		{"plain http", func(r *http.Request) *http.Request { r.TLS = nil; return r }, 400, "invalid_request"},
		{"synchronizer", func(r *http.Request) *http.Request { r.Header.Set("X-CSRF-Token", "forbidden"); return r }, 400, "invalid_request"},
		{"flow cookie not a token", func(r *http.Request) *http.Request {
			cookies := r.Cookies()
			r.Header.Del("Cookie")
			for _, c := range cookies {
				if c.Name == "__Host-identity_flow" {
					c.Value = strings.Repeat("A", 22)
				}
				r.AddCookie(c)
			}
			return r
		}, 400, "invalid_request"},
		{"forged device", func(r *http.Request) *http.Request {
			cookies := r.Cookies()
			r.Header.Del("Cookie")
			for _, c := range cookies {
				if c.Name == "__Host-identity_device" {
					c.Value = strings.Repeat("A", 114)
				}
				r.AddCookie(c)
			}
			return r
		}, 403, "denied"},
		{"null flow", body(`{"flowID":null,"callbackURL":""}`), 400, "invalid_request"},
		{"mistyped callback", body(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","callbackURL":1}`), 400, "invalid_request"},
		{"null remember", body(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","callbackURL":"","remember":null}`), 400, "invalid_request"},
		{"mistyped remember", body(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","callbackURL":"","remember":"yes"}`), 400, "invalid_request"},
		{"other third field", body(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","callbackURL":"","other":true}`), 400, "invalid_request"},
		{"malformed flow", body(`{"flowID":"not-a-flow","callbackURL":""}`), 400, "invalid_request"},
		{"other callback", body(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","callbackURL":"https://other.example/cb"}`), 400, "invalid_request"},
	}
	for _, row := range rows {
		c, owner, request := signinFixture(t)
		got := serveSigninCoverage(t, c, row.edit(request()))
		if got.status != row.status || got.out.Error != row.code || got.out.CommitOutcome != "none" || got.out.CommandID != "" || got.out.SignedIn || owner.reads != 0 || owner.calls != 0 {
			t.Fatal("malformed signin was not refused exactly", row.name, got.status, got.out)
		}
	}
	// An explicit remember choice passes decode and reaches the owner.
	for remember, choice := range map[string]session.RememberChoice{"false": session.BrowserSession, "true": session.PersistentSession} {
		c, owner, request := signinFixture(t)
		got := serveSigninCoverage(t, c, replaceBody(request(), `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","callbackURL":"","remember":`+remember+`}`))
		if got.status != 403 || got.out.Error != "denied" || owner.calls != 1 || owner.request.Remember.Choice() != choice {
			t.Fatal("an explicit remember choice was not carried to the owner", remember, got.status, got.out)
		}
	}
}

func TestSigninRefusesAnUnprovenSource(t *testing.T) {
	for _, row := range []struct {
		err    error
		status int
		code   string
	}{
		{identity.ForbiddenError{}, 403, "denied"},
		{errors.New("source outage"), 503, "unavailable"},
	} {
		c, base, request := signinFixture(t)
		owner := &sourceOwner{signinOwner: base, sourceErr: row.err}
		c.Service = owner
		got := serveSigninCoverage(t, c, request())
		if got.status != row.status || got.out.Error != row.code || got.out.CommitOutcome != "none" || owner.reads != 1 || base.calls != 0 {
			t.Fatal("an unproven signin source was not refused exactly", row.err, got.status, got.out)
		}
	}
}

func TestSigninRefusesADeviceExpiringBeforeTheNativeCall(t *testing.T) {
	// skip 0: the Admit check sees the expiry; skip 2: Admit and the start
	// stamp see the live device and the Handle check sees the expiry.
	for _, skip := range []int32{0, 2} {
		c, base, request := signinFixture(t)
		clock := &steppedClock{base: c.Now(), jump: 2 * time.Hour, skip: skip}
		c.Now = clock.now
		owner := &sourceOwner{signinOwner: base, onSource: func() { clock.armed.Store(true) }}
		c.Service = owner
		got := serveSigninCoverage(t, c, request())
		if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "none" || owner.reads != 1 || base.calls != 0 {
			t.Fatal("an expired device reached the native signin", skip, got.status, got.out)
		}
	}
}

func TestSigninRefusesAForeignRecovery(t *testing.T) {
	for name, scope := range map[string]struct {
		tenant identity.TenantID
		actor  identity.ActorID
	}{"tenant": {"tenant-b", "public-ingress"}, "actor": {"tenant-a", "other-ingress"}} {
		c, owner, request := signinFixture(t)
		_, recovery := signinRecovery(t, c, scope.tenant, scope.actor)
		owner.result = &anonymous.SigninResult{Outcome: identity.CommitOutcomeCommitted, Recovery: recovery, Replayed: true}
		got := serveSigninCoverage(t, c, request())
		if got.status != 503 || got.out.Error != "unavailable" || got.out.CommandID != "" || got.out.Recovery != nil || owner.calls != 1 {
			t.Fatal("a foreign signin recovery was projected", name, got.status, got.out)
		}
	}
}

func TestSigninReportsUncommittedOutcomesWithoutError(t *testing.T) {
	for _, row := range []struct {
		outcome identity.CommitOutcome
		status  int
		code    string
		word    string
		retry   string
	}{
		{identity.CommitOutcomeNotCommitted, 403, "denied", "not_committed", ""},
		{identity.CommitOutcomeConflict, 409, "conflict", "conflict", ""},
		{identity.CommitOutcomeInProgress, 409, "in_progress", "in_progress", "3"},
		{identity.CommitOutcomeUnknown, 503, "unavailable", "unknown", ""},
	} {
		c, owner, request := signinFixture(t)
		id, recovery := signinRecovery(t, c, "tenant-a", c.ActorID)
		owner.result = &anonymous.SigninResult{Outcome: row.outcome, Recovery: recovery, RetryAfter: 2500 * time.Millisecond}
		owner.err = nil
		got := serveSigninCoverage(t, c, request())
		if got.status != row.status || got.out.Error != row.code || got.out.CommitOutcome != row.word || got.out.CommandID != id || got.out.SignedIn || got.header.Get("Retry-After") != row.retry || owner.calls != 1 {
			t.Fatal("an uncommitted signin outcome was not reported exactly", row.word, got.status, got.out, got.header.Get("Retry-After"))
		}
	}
	// A commit without a recovery names no command and delivers nothing.
	c, owner, request := signinFixture(t)
	owner.result = &anonymous.SigninResult{Outcome: identity.CommitOutcomeCommitted}
	owner.err = nil
	got := serveSigninCoverage(t, c, request())
	if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "committed" || got.out.CommandID != "" || got.out.SignedIn {
		t.Fatal("a commit without a recovery was admitted", got.status, got.out)
	}
}

func TestSigninReportsAnErrorWithNoOutcome(t *testing.T) {
	c, owner, request := signinFixture(t)
	owner.result = &anonymous.SigninResult{}
	owner.err = identity.UnavailableError{}
	got := serveSigninCoverage(t, c, request())
	if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "none" || got.out.CommandID != "" || owner.calls != 1 {
		t.Fatal("an owner error with no outcome was not reported exactly", got.status, got.out)
	}
}

func TestSigninRefusesAFreshResultBentFromItsRequest(t *testing.T) {
	for name, bend := range map[string]func(*anonymous.SigninResult){
		"no session":        func(r *anonymous.SigninResult) { r.Session.Session = session.Session{} },
		"other command":     func(r *anonymous.SigninResult) { r.Session.CommandID = "AgICAgICAgICAgICAgICAg" },
		"replayed issuance": func(r *anonymous.SigninResult) { r.Session.Replayed = true },
		"uncommitted issue": func(r *anonymous.SigninResult) { r.Session.CommitOutcome = identity.CommitOutcomeUnknown },
		"no synchronizer":   func(r *anonymous.SigninResult) { r.CSRFToken = session.CSRFToken{} },
		"no token":          func(r *anonymous.SigninResult) { r.Session.Token = session.Token{} },
		"cookie name":       func(r *anonymous.SigninResult) { r.Session.Cookie.Name = "__Host-other" },
	} {
		c, owner, request := signinFixture(t)
		result := freshGuestResult(t, c)
		bend(&result)
		owner.result, owner.err = &result, nil
		got := serveSigninCoverage(t, c, request())
		if got.status != 503 || got.out.Error != "unavailable" || got.out.SignedIn || owner.calls != 1 {
			t.Fatal("a bent fresh signin delivered credentials", name, got.status, got.out)
		}
	}
	// A session stamped beyond the clock-lead bound cannot be judged.
	c, owner, request := signinFixture(t)
	result := guestResultStampedAt(t, c, c.Now().Add(identity.MaximumStampLead+time.Minute))
	owner.result, owner.err = &result, nil
	if got := serveSigninCoverage(t, c, request()); got.status != 503 || got.out.Error != "unavailable" || got.out.SignedIn {
		t.Fatal("a session stamped ahead of the lead was delivered", got.status, got.out)
	}
	// A session whose absolute lifetime already passed is not delivered.
	c, owner, request = signinFixture(t)
	result = guestResultStampedAt(t, c, c.Now().Add(-2*time.Hour))
	owner.result, owner.err = &result, nil
	if got := serveSigninCoverage(t, c, request()); got.status != 503 || got.out.Error != "unavailable" || got.out.SignedIn {
		t.Fatal("an expired session was delivered", got.status, got.out)
	}
}

// The constructor does not bound CallbackURL, so a configured callback the
// native request refuses (anonymous/signin.go:54, visibleText) reaches the
// request validation and is refused there, before any owner work.
func TestSigninRequestValidationRefusesAnInvisibleCallback(t *testing.T) {
	c, owner, request := signinFixture(t)
	c.CallbackURL = "https://tenant.example/call back"
	got := serveSigninCoverage(t, c, replaceBody(request(), `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","callbackURL":"https://tenant.example/call back"}`))
	if got.status != 400 || got.out.Error != "invalid_request" || got.out.CommitOutcome != "none" || owner.reads != 0 || owner.calls != 0 {
		t.Fatal("an invisible callback reached native work", got.status, got.out)
	}
}

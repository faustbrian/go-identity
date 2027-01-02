package passkeyhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

func TestSessionDeletionHandlerRefusesEveryInvalidConfiguration(t *testing.T) {
	base, _, _, _, _, _ := sessionDeletionFixture(t)
	sixteen := base
	sixteen.CSRFKeys = distinctCSRFKeys(t, 16)
	if _, err := NewSessionDeletionHandler(sixteen); err != nil {
		t.Fatal("sixteen distinct keys were refused", err)
	}
	for name, mutate := range map[string]func(*SessionDeletionConfig){
		"no sessions":           func(c *SessionDeletionConfig) { c.Sessions = nil },
		"no service":            func(c *SessionDeletionConfig) { c.Service = nil },
		"no rate":               func(c *SessionDeletionConfig) { c.Rate = nil },
		"no clock":              func(c *SessionDeletionConfig) { c.Now = nil },
		"no policy revision":    func(c *SessionDeletionConfig) { c.PolicyRevision = 0 },
		"no audience":           func(c *SessionDeletionConfig) { c.Audience = "" },
		"duration too short":    func(c *SessionDeletionConfig) { c.MaximumDuration = time.Millisecond - 1 },
		"duration too long":     func(c *SessionDeletionConfig) { c.MaximumDuration = 30*time.Second + 1 },
		"no csrf keys":          func(c *SessionDeletionConfig) { c.CSRFKeys = nil },
		"too many csrf keys":    func(c *SessionDeletionConfig) { c.CSRFKeys = distinctCSRFKeys(t, 17) },
		"zero csrf key version": func(c *SessionDeletionConfig) { c.CSRFKeys = append(distinctCSRFKeys(t, 1), session.CSRFKey{}) },
		"duplicate csrf key":    func(c *SessionDeletionConfig) { c.CSRFKeys = append(distinctCSRFKeys(t, 2), distinctCSRFKeys(t, 1)...) },
		"invalid network":       func(c *SessionDeletionConfig) { c.Network = identityhttp.NetworkConfig{} },
		"invalid origin":        func(c *SessionDeletionConfig) { c.Origin = "" },
		"invalid cookie":        func(c *SessionDeletionConfig) { c.SessionCookie = session.CookiePolicy{} },
	} {
		c := base
		mutate(&c)
		if h, err := NewSessionDeletionHandler(c); h != nil || err == nil {
			t.Fatal("an invalid session deletion configuration was accepted", name)
		}
	}
}

// Every phase of session deletion reaches the native owner only with a
// parseable current session for this audience that stays fresh through
// admission and delivery.
func TestSessionDeletionRefusesEveryForeignRequest(t *testing.T) {
	unknown, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	unknownWire, _ := unknown.Reveal()
	for name, tc := range map[string]struct {
		config  func(*SessionDeletionConfig)
		request func(*http.Request)
		status  int
	}{
		"malformed token":      {request: func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session=short") }, status: 400},
		"unknown session":      {request: func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session="+unknownWire) }, status: 401},
		"lapsed session":       {config: func(c *SessionDeletionConfig) { c.Now = steppedClock(c.Now(), 0) }, status: 503},
		"other audience":       {config: func(c *SessionDeletionConfig) { c.Audience = "other-audience" }, status: 503},
		"lapsed before admit":  {config: func(c *SessionDeletionConfig) { c.Now = steppedClock(c.Now(), 1) }, status: 503},
		"lapsed before handle": {config: func(c *SessionDeletionConfig) { c.Now = steppedClock(c.Now(), 2) }, status: 503},
	} {
		for _, wire := range []string{sessionDeletionOptionsWire, sessionDeletionCompleteWire, sessionDeletionRecoverWire} {
			t.Run(name, func(t *testing.T) {
				c, owner, _, _, cookie, csrf := sessionDeletionFixture(t)
				if tc.config != nil {
					tc.config(&c)
				}
				h, err := NewSessionDeletionHandler(c)
				if err != nil {
					t.Fatal(err)
				}
				r := deletionRequest(wire, cookie, csrf)
				if tc.request != nil {
					tc.request(r)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.status || owner.options+owner.completions+owner.recoveries != 0 {
					t.Fatal("a foreign session deletion reached the native owner", w.Code, w.Body.String())
				}
			})
		}
	}
}

func TestSessionEnrollmentHandlersRefuseEveryInvalidConfiguration(t *testing.T) {
	base, _, _, _, _ := sessionEnrollmentFixture(t)
	for _, complete := range []bool{false, true} {
		sixteen := base
		sixteen.CSRFKeys = distinctCSRFKeys(t, 16)
		if _, err := newSessionEnrollmentHandler(sixteen, nil, complete); err != nil {
			t.Fatal("sixteen distinct keys were refused", complete, err)
		}
		for name, mutate := range map[string]func(*SessionEnrollmentConfig){
			"no sessions":           func(c *SessionEnrollmentConfig) { c.Sessions = nil },
			"no service":            func(c *SessionEnrollmentConfig) { c.Service = nil },
			"no options rate":       func(c *SessionEnrollmentConfig) { c.OptionsRate = nil },
			"no verification rate":  func(c *SessionEnrollmentConfig) { c.VerificationRate = nil },
			"no clock":              func(c *SessionEnrollmentConfig) { c.Now = nil },
			"no policy revision":    func(c *SessionEnrollmentConfig) { c.PolicyRevision = 0 },
			"no audience":           func(c *SessionEnrollmentConfig) { c.Audience = "" },
			"duration too short":    func(c *SessionEnrollmentConfig) { c.MaximumDuration = time.Millisecond - 1 },
			"duration too long":     func(c *SessionEnrollmentConfig) { c.MaximumDuration = 30*time.Second + 1 },
			"no csrf keys":          func(c *SessionEnrollmentConfig) { c.CSRFKeys = nil },
			"too many csrf keys":    func(c *SessionEnrollmentConfig) { c.CSRFKeys = distinctCSRFKeys(t, 17) },
			"zero csrf key version": func(c *SessionEnrollmentConfig) { c.CSRFKeys = append(distinctCSRFKeys(t, 1), session.CSRFKey{}) },
			"duplicate csrf key": func(c *SessionEnrollmentConfig) {
				c.CSRFKeys = append(distinctCSRFKeys(t, 2), distinctCSRFKeys(t, 1)...)
			},
			"invalid network": func(c *SessionEnrollmentConfig) { c.Network = identityhttp.NetworkConfig{} },
			"invalid origin":  func(c *SessionEnrollmentConfig) { c.Origin = "" },
			"invalid cookie":  func(c *SessionEnrollmentConfig) { c.SessionCookie = session.CookiePolicy{} },
		} {
			c := base
			mutate(&c)
			if h, err := newSessionEnrollmentHandler(c, nil, complete); h != nil || err == nil {
				t.Fatal("an invalid session enrollment configuration was accepted", name, complete)
			}
		}
	}
}

// Session enrollment reaches the native owner only with the session mode,
// a parseable current session for this audience, open rate admission and
// freshness through admission and delivery.
func TestSessionEnrollmentRefusesEveryForeignRequest(t *testing.T) {
	unknown, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	unknownWire, _ := unknown.Reveal()
	type phase struct {
		operation, body string
	}
	phases := []phase{{"register-options", enrollmentAssertionWire}, {"register-options", enrollmentRegistrationWire}, {"register-verify", enrollmentCompleteWire}}
	for name, tc := range map[string]struct {
		config    func(*SessionEnrollmentConfig)
		closeRate bool
		request   func(*http.Request)
		body      string
		status    int
	}{
		"not session mode": {body: `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ"}`, status: 400},
		"malformed token":  {request: func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session=short") }, status: 400},
		"unknown session":  {request: func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session="+unknownWire) }, status: 401},
		"closed rate":      {closeRate: true, status: 503},
		"lapsed session":   {config: func(c *SessionEnrollmentConfig) { c.Now = steppedClock(c.Now(), 0) }, status: 503},
		"other audience":   {config: func(c *SessionEnrollmentConfig) { c.Audience = "other-audience" }, status: 503},
	} {
		for _, p := range phases {
			t.Run(name, func(t *testing.T) {
				c, owner, _, cookie, csrf := sessionEnrollmentFixture(t)
				if tc.config != nil {
					tc.config(&c)
				}
				var h http.Handler
				var err error
				if p.operation == "register-verify" {
					h, err = NewSessionEnrollmentVerifyHandler(c)
				} else {
					h, err = NewSessionEnrollmentOptionsHandler(c)
				}
				if err != nil {
					t.Fatal(err)
				}
				// Close only the rate owner this phase admits through, so the
				// row refuses for that owner alone.
				if tc.closeRate && p.operation == "register-verify" {
					if err := c.VerificationRate.Close(); err != nil {
						t.Fatal(err)
					}
				} else if tc.closeRate {
					if err := c.OptionsRate.Close(); err != nil {
						t.Fatal(err)
					}
				}
				body := p.body
				if tc.body != "" {
					body = tc.body
				}
				r := enrollmentRequest(p.operation, body, cookie, csrf)
				if tc.request != nil {
					tc.request(r)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.status || owner.assertions+owner.registrations+owner.sources+owner.completions != 0 {
					t.Fatal("a foreign session enrollment reached the native owner", p.body, w.Code, w.Body.String())
				}
			})
		}
	}
}

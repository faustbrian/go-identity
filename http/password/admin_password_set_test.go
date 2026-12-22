package passwordhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// These ports never authenticate or authorize. Genuine administrator success
// belongs to the selected native PostgreSQL consumer, not a transport double.
type unavailableAdminPasswordSet struct{ calls int }

func (o *unavailableAdminPasswordSet) Set(context.Context, password.KeyedAdminPasswordSetRequest) (password.AdminPasswordSetResult, error) {
	o.calls++
	return password.AdminPasswordSetResult{}, identity.UnavailableError{}
}
func (o *unavailableAdminPasswordSet) SetWithAdmission(context.Context, password.KeyedAdminPasswordSetRequest, func(context.Context, identity.UserID) error) (password.AdminPasswordSetResult, error) {
	o.calls++
	return password.AdminPasswordSetResult{}, identity.UnavailableError{}
}
func (o *unavailableAdminPasswordSet) Recover(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (password.AdminPasswordSetResult, error) {
	panic("HTTP must not create a recovery path")
}

type unusedAdminPasswordRate struct{ calls int }

func (*unusedAdminPasswordRate) Configured() bool { return true }
func (r *unusedAdminPasswordRate) AdmitAdminPasswordSet(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error) {
	r.calls++
	return 0, identity.UnavailableError{}
}

func TestAdminPasswordSetTransportRejectsBeforeAuthority(t *testing.T) {
	f := newChange(t, session.CredentialCookie)
	f.reader.observation = session.SessionObservation{} // no positive authentication source
	owner, rate := &unavailableAdminPasswordSet{}, &unusedAdminPasswordRate{}
	c := passwordhttp.AdminPasswordSetConfig{Network: f.config.Network, Sessions: f.config.Sessions, Service: owner, Rate: rate, Cookie: f.config.Cookie, TrustedOrigins: f.config.TrustedOrigins, PolicyRevision: 1, Now: f.clock.Now, MaximumDuration: time.Second}
	h, err := passwordhttp.NewAdminPasswordSetHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	valid := `{"userID":"AAAAAAAAAAAAAAAAAAAAAQ","newPassword":" replacement password ","forceChange":false,"sessionDisposition":"revoke-all","reason":"helpdesk reset"}`
	for _, tc := range []struct {
		name, body string
		mutate     func(*http.Request)
		status     int
	}{
		{"missing explicit false", strings.Replace(valid, `"forceChange":false,`, "", 1), nil, 400},
		{"forced profile unavailable", strings.Replace(valid, `"forceChange":false`, `"forceChange":true`, 1), nil, 400},
		{"null force", strings.Replace(valid, `"forceChange":false`, `"forceChange":null`, 1), nil, 400},
		{"no revocation", strings.Replace(valid, "revoke-all", "retain", 1), nil, 400},
		{"empty reason", strings.Replace(valid, "helpdesk reset", "", 1), nil, 400},
		{"extra authority", strings.TrimSuffix(valid, "}") + `,"actorID":"admin"}`, nil, 400},
		{"missing key", valid, func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"duplicate key", valid, func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") }, 400},
		{"query", valid, func(r *http.Request) { r.URL.RawQuery = "userID=other" }, 400},
		{"no authenticated primary", valid, nil, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := changeRequest(f)
			r.URL.Path = "/v1/admin/user-password-set"
			r.Body, r.ContentLength = httpBody(tc.body), int64(len(tc.body))
			if tc.mutate != nil {
				tc.mutate(r)
			}
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status=%d want=%d", w.Code, tc.status)
			}
			if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("unsafe response channels")
			}
		})
	}
	if owner.calls != 0 || rate.calls != 0 {
		t.Fatal("untrusted input reached mutation or quota")
	}
}

type expiringAdminPasswordSet struct {
	calls  int
	during func()
	err    error
	admit  bool
}

func (o *expiringAdminPasswordSet) Set(context.Context, password.KeyedAdminPasswordSetRequest) (password.AdminPasswordSetResult, error) {
	panic("admission is required")
}
func (o *expiringAdminPasswordSet) SetWithAdmission(ctx context.Context, _ password.KeyedAdminPasswordSetRequest, admit func(context.Context, identity.UserID) error) (password.AdminPasswordSetResult, error) {
	o.calls++
	if o.during != nil {
		o.during()
	}
	if o.admit {
		bounded, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		if err := admit(bounded, "user-a"); err != nil {
			return password.AdminPasswordSetResult{}, err
		}
	}
	return password.AdminPasswordSetResult{}, o.err
}
func (o *expiringAdminPasswordSet) Recover(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (password.AdminPasswordSetResult, error) {
	panic("HTTP must not create a recovery path")
}

// An expired session is 401 at every admin set stage: before the owner,
// at admission and when the owner denies a session that expired meanwhile.
func TestAdminPasswordSetExpiredSessionIsUnauthenticated(t *testing.T) {
	body := `{"userID":"AAAAAAAAAAAAAAAAAAAAAQ","newPassword":" replacement password ","forceChange":false,"sessionDisposition":"revoke-all","reason":"helpdesk reset"}`
	for _, stage := range []string{"authenticate", "admission", "owner"} {
		t.Run(stage, func(t *testing.T) {
			f := newChange(t, session.CredentialCookie)
			owner := &expiringAdminPasswordSet{}
			expire := func() { f.clock.now = f.clock.now.Add(21 * time.Second) }
			switch stage {
			case "admission":
				owner.during, owner.admit = expire, true
			case "owner":
				owner.during, owner.err = expire, identity.ForbiddenError{}
			}
			c := passwordhttp.AdminPasswordSetConfig{Network: f.config.Network, Sessions: f.config.Sessions, Service: owner, Rate: &unusedAdminPasswordRate{}, Cookie: f.config.Cookie, TrustedOrigins: f.config.TrustedOrigins, PolicyRevision: 1, Now: f.clock.Now, MaximumDuration: time.Second}
			if stage == "authenticate" {
				// The session service reads at the original instant; only the
				// handler's clock has moved past the read's validity.
				c.Now = func() time.Time { return f.clock.now.Add(21 * time.Second) }
			}
			h, err := passwordhttp.NewAdminPasswordSetHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := changeRequest(f)
			r.URL.Path = "/v1/admin/user-password-set"
			r.Body, r.ContentLength = httpBody(body), int64(len(body))
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			wantCalls := 1
			if stage == "authenticate" {
				wantCalls = 0
			}
			if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"error":"denied"`) || owner.calls != wantCalls {
				t.Fatal("expired admin session was not unauthenticated", w.Code, owner.calls)
			}
		})
	}
}

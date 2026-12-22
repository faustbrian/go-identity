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
	result password.AdminPasswordSetResult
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
	return o.result, o.err
}
func (o *expiringAdminPasswordSet) Recover(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (password.AdminPasswordSetResult, error) {
	panic("HTTP must not create a recovery path")
}

// Only a session past its lifetime is expired (401) at every admin set stage;
// a lapsed read window stays 503 before the owner and 403 after an owner
// denial, and a committed denial is never reclassified. The fixture session
// idles out 5s after the request starts; its read window is 20s.
func TestAdminPasswordSetExpiredSessionIsUnauthenticated(t *testing.T) {
	const nearIdle = 30*time.Minute - 5*time.Second
	body := `{"userID":"AAAAAAAAAAAAAAAAAAAAAQ","newPassword":" replacement password ","forceChange":false,"sessionDisposition":"revoke-all","reason":"helpdesk reset"}`
	for _, row := range []struct {
		name      string
		idle      time.Duration
		handler   time.Duration
		during    time.Duration
		admit     bool
		committed bool
		ownerErr  error
		status    int
		calls     int
	}{
		{name: "lifetime expiry at authenticate", idle: nearIdle, handler: 6 * time.Second, status: http.StatusUnauthorized},
		{name: "window lapse at authenticate", idle: time.Minute, handler: 21 * time.Second, status: http.StatusServiceUnavailable},
		{name: "lifetime expiry at admission", idle: nearIdle, during: 6 * time.Second, admit: true, status: http.StatusUnauthorized, calls: 1},
		{name: "window lapse at admission", idle: time.Minute, during: 21 * time.Second, admit: true, status: http.StatusServiceUnavailable, calls: 1},
		{name: "owner deny after lifetime expiry", idle: nearIdle, during: 6 * time.Second, ownerErr: identity.ForbiddenError{}, status: http.StatusUnauthorized, calls: 1},
		{name: "owner deny after window lapse", idle: time.Minute, during: 21 * time.Second, ownerErr: identity.ForbiddenError{}, status: http.StatusForbidden, calls: 1},
		{name: "committed deny after lifetime expiry", idle: nearIdle, during: 6 * time.Second, ownerErr: identity.ForbiddenError{}, committed: true, status: http.StatusForbidden, calls: 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newChangeActive(t, session.CredentialCookie, row.idle)
			owner := &expiringAdminPasswordSet{admit: row.admit, err: row.ownerErr}
			if row.committed {
				owner.result = password.AdminPasswordSetResult{CommandID: changeCommandID, Outcome: identity.CommitOutcomeCommitted}
			}
			if row.during != 0 {
				owner.during = func() { f.clock.now = f.clock.now.Add(row.during) }
			}
			c := passwordhttp.AdminPasswordSetConfig{Network: f.config.Network, Sessions: f.config.Sessions, Service: owner, Rate: &unusedAdminPasswordRate{}, Cookie: f.config.Cookie, TrustedOrigins: f.config.TrustedOrigins, PolicyRevision: 1, Now: f.clock.Now, MaximumDuration: time.Second}
			if row.handler != 0 {
				// The session service reads at the original instant; only the
				// handler's clock has moved.
				c.Now = func() time.Time { return f.clock.now.Add(row.handler) }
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
			if w.Code != row.status || owner.calls != row.calls {
				t.Fatal("admin session validity misclassified", w.Code, owner.calls)
			}
		})
	}
}

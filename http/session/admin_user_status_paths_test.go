package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

const adminStatusBanBody = `{"userID":"target-user","reason":"policy-reason"}`

// The status constructor passes on the network resolver's own refusal.
func TestAdminUserStatusFeatureRefusesAnInvalidNetwork(t *testing.T) {
	_, _, c := adminStatusFixture(t)
	c.Network.Limits.MaximumHeaderBytes = 0
	if _, err := sessionhttp.NewAdminUserStatusFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid network configuration was accepted", err)
	}
}

// The operation handler answers a foreign path with 404 and any method but
// POST with 405 and an Allow header, with commitOutcome none and before any
// native work.
func TestAdminUserStatusRefusesForeignPathAndMethod(t *testing.T) {
	p, rate, c := adminStatusFixture(t)
	f, err := sessionhttp.NewAdminUserStatusFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	var ban http.Handler
	for _, op := range f.Operations() {
		if op.Record.OperationID == "identity.admin.user-ban" {
			ban = op.Handler
		}
	}
	if ban == nil {
		t.Fatal("ban operation not selected")
	}
	foreign := adminStatusRequest(true, adminStatusBanBody)
	foreign.URL.Path = "/v1/admin/user-ban/"
	if w := serveAdminStatus(t, ban, foreign); w.Code != http.StatusNotFound || w.Body.String() != "{\"commitOutcome\":\"none\",\"error\":\"not_found\"}\n" {
		t.Fatal("a foreign path reached the ban handler", w.Code, w.Body.String())
	}
	get := adminStatusRequest(true, adminStatusBanBody)
	get.Method = http.MethodGet
	if w := serveAdminStatus(t, ban, get); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost || w.Body.String() != "{\"commitOutcome\":\"none\",\"error\":\"method_not_allowed\"}\n" {
		t.Fatal("a GET reached the ban handler", w.Code, w.Header(), w.Body.String())
	}
	if p.calls != 0 || rate.calls != 0 {
		t.Fatal("a refused request reached native work or quota", p.calls, rate.calls)
	}
}

// An admission context without a deadline, or with one past the request's,
// is refused before the quota.
func TestAdminUserStatusRefusesAnUnboundedAdmissionDeadline(t *testing.T) {
	for name, bounded := range map[string]func(context.Context) context.Context{
		"no-deadline": func(context.Context) context.Context { return context.Background() },
		"extended": func(context.Context) context.Context {
			ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
			t.Cleanup(cancel)
			return ctx
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, rate, c := adminStatusFixture(t)
			p.bounded, p.ignoreAdmission = bounded, true
			h, _ := adminStatusHandler(t, c)
			w := serveAdminStatus(t, h, adminStatusRequest(true, adminStatusBanBody))
			if w.Code != http.StatusServiceUnavailable || rate.calls != 0 {
				t.Fatal("an unbounded admission reached the quota", w.Code, rate.calls, w.Body.String())
			}
		})
	}
}

// An unreadable socket peer is an outage before native work.
func TestAdminUserStatusAnswersUnavailableForAnUnreadablePeer(t *testing.T) {
	p, rate, c := adminStatusFixture(t)
	h, _ := adminStatusHandler(t, c)
	r := adminStatusRequest(true, adminStatusBanBody)
	r.RemoteAddr = "not-a-socket-address"
	w := serveAdminStatus(t, h, r)
	if w.Code != http.StatusServiceUnavailable || p.calls != 0 || rate.calls != 0 {
		t.Fatal("an unreadable peer reached native work", w.Code, w.Body.String(), p.calls, rate.calls)
	}
}

// Every position of the expiry instant other than its separators must be a
// digit.
func TestAdminUserStatusRefusesANonDigitExpiry(t *testing.T) {
	p, rate, c := adminStatusFixture(t)
	h, _ := adminStatusHandler(t, c)
	body := `{"userID":"target-user","reason":"policy-reason","expiresAt":"2026-12-0xT00:00:00Z"}`
	if w := serveAdminStatus(t, h, adminStatusRequest(true, body)); w.Code != http.StatusBadRequest || p.calls != 0 || rate.calls != 0 {
		t.Fatal("a non-digit expiry reached native", w.Code, p.calls, rate.calls)
	}
}

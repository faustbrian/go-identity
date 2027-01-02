package sessionhttp_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

const legalHoldReleasePath = "/v1/audit-retention/legal-hold/release"

// An admission context without a deadline, or with one past the request's,
// is refused before the quota.
func TestAuditLegalHoldRefusesAnUnboundedAdmissionDeadline(t *testing.T) {
	for name, bounded := range map[string]func(context.Context) context.Context{
		"no-deadline": func(context.Context) context.Context { return context.Background() },
		"extended": func(context.Context) context.Context {
			ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
			t.Cleanup(cancel)
			return ctx
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, n, r := legalHoldHandler(t)
			n.bounded = bounded
			w := serveAuditPolicy(t, h, legalHoldRequest(t, legalHoldReleasePath, legalHoldReleaseBody, false))
			if w.Code != http.StatusServiceUnavailable || r.calls != 0 || strings.Contains(w.Body.String(), "holdVersion") {
				t.Fatal("an unbounded admission reached the quota", w.Code, r.calls, w.Body.String())
			}
		})
	}
}

// A quota answer that arrives after the admitted context ended is not
// trusted, even a well-formed rate limit.
func TestAuditLegalHoldDiscardsAQuotaAnswerAfterCancellation(t *testing.T) {
	h, _, n, r := legalHoldHandler(t)
	var cancel context.CancelFunc
	n.bounded = func(ctx context.Context) context.Context {
		bounded, stop := context.WithCancel(ctx)
		cancel = stop
		return bounded
	}
	r.during = func() { cancel() }
	r.retry, r.err = time.Second, identityhttp.ErrRateLimited
	w := serveAuditPolicy(t, h, legalHoldRequest(t, legalHoldReleasePath, legalHoldReleaseBody, false))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "" || w.Body.String() != "{\"error\":\"unavailable\"}\n" || r.calls != 1 {
		t.Fatal("a quota answer after cancellation was trusted", w.Code, w.Header(), w.Body.String(), r.calls)
	}
}

// Refusals before native work: an unreadable socket peer is an outage; a
// missing session cookie, a malformed body, an impossible instant and a hold
// ID outside 1 to 128 bytes are invalid requests.
func TestAuditLegalHoldRefusesBeforeNative(t *testing.T) {
	const createPath = "/v1/audit-retention/legal-hold/create"
	for _, tc := range []struct {
		name, path, body string
		keyed            bool
		change           func(*http.Request)
		status           int
	}{
		{"unreadable-peer", legalHoldReleasePath, legalHoldReleaseBody, false, func(r *http.Request) { r.RemoteAddr = "not-a-socket-address" }, http.StatusServiceUnavailable},
		{"no-session-cookie", legalHoldReleasePath, legalHoldReleaseBody, false, func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusBadRequest},
		{"malformed-json", legalHoldReleasePath, `{"holdID":`, false, nil, http.StatusBadRequest},
		{"impossible-month", createPath, strings.Replace(legalHoldCreateBody, "2030-01-01T00:00:00Z", "2030-13-01T00:00:00Z", 1), true, nil, http.StatusBadRequest},
		{"empty-hold-id", legalHoldReleasePath, strings.Replace(legalHoldReleaseBody, "hold-1", "", 1), false, nil, http.StatusBadRequest},
		{"long-hold-id", legalHoldReleasePath, strings.Replace(legalHoldReleaseBody, "hold-1", strings.Repeat("h", 129), 1), false, nil, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, n, r := legalHoldHandler(t)
			req := legalHoldRequest(t, tc.path, tc.body, tc.keyed)
			if tc.change != nil {
				tc.change(req)
			}
			w := serveAuditPolicy(t, h, req)
			if w.Code != tc.status || n.calls != 0 || r.calls != 0 {
				t.Fatal("a refused request answered", w.Code, w.Body.String(), n.calls, r.calls)
			}
		})
	}
}

package sessionhttp_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

// The operation handler answers a foreign path with 404 and any method but
// POST with 405 and an Allow header, before any native work.
func TestAuditRetentionPolicyUpdateRefusesForeignPathAndMethod(t *testing.T) {
	n, rate, c := auditPolicyFixture(t)
	op, err := sessionhttp.NewAuditRetentionPolicyUpdateOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	foreign := auditPolicyRequest(auditPolicyBody)
	foreign.URL.Path, foreign.URL.RawPath = "/v1/audit-retention/policy/update%2F", "/v1/audit-retention/policy/update%2F"
	if w := serveAuditPolicy(t, op.Handler, foreign); w.Code != http.StatusNotFound || w.Body.String() != "{\"error\":\"not_found\"}\n" {
		t.Fatal("a foreign path reached the policy update", w.Code, w.Body.String())
	}
	get := auditPolicyRequest(auditPolicyBody)
	get.Method = http.MethodGet
	if w := serveAuditPolicy(t, op.Handler, get); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost || w.Body.String() != "{\"error\":\"method_not_allowed\"}\n" {
		t.Fatal("a GET reached the policy update", w.Code, w.Header(), w.Body.String())
	}
	if n.calls != 0 || rate.calls != 0 {
		t.Fatal("a refused request reached native work or quota", n.calls, rate.calls)
	}
}

// A socket peer the resolver cannot read is an outage, not a malformed
// request: 503 before native work.
func TestAuditRetentionPolicyUpdateAnswersUnavailableForAnUnreadablePeer(t *testing.T) {
	n, rate, c := auditPolicyFixture(t)
	op, err := sessionhttp.NewAuditRetentionPolicyUpdateOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	r := auditPolicyRequest(auditPolicyBody)
	r.RemoteAddr = "not-a-socket-address"
	if w := serveAuditPolicy(t, op.Handler, r); w.Code != http.StatusServiceUnavailable || w.Body.String() != "{\"error\":\"unavailable\"}\n" || n.calls != 0 || rate.calls != 0 {
		t.Fatal("an unreadable peer was not answered as unavailable before native work", w.Code, w.Body.String(), n.calls, rate.calls)
	}
}

// A quota answer that arrives after the admitted deadline ended is not
// trusted, even a well-formed rate limit: 503 without Retry-After.
func TestAuditRetentionPolicyUpdateDiscardsAQuotaAnswerAfterCancellation(t *testing.T) {
	n, rate, c := auditPolicyFixture(t)
	var cancel context.CancelFunc
	n.admissionContext = func(ctx context.Context) context.Context {
		bounded, stop := context.WithCancel(ctx)
		cancel = stop
		return bounded
	}
	rate.during = func() { cancel() }
	rate.retry, rate.err = time.Second, identityhttp.ErrRateLimited
	h, _ := auditPolicyHandler(t, c)
	w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "" || w.Body.String() != "{\"error\":\"unavailable\"}\n" || rate.calls != 1 {
		t.Fatal("a quota answer after cancellation was trusted", w.Code, w.Header(), w.Body.String(), rate.calls)
	}
}

// The committed audit ID is either a canonical subject ID or 32 lowercase
// hexadecimal digits that are not all zero: other 32-character forms are
// withheld.
func TestAuditRetentionPolicyUpdateAcceptsOnlyCanonicalHexAuditIDs(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		status   int
	}{
		{"lowercase-hex", "0123456789abcdef0123456789abcdef", http.StatusOK},
		{"uppercase-hex", "0123456789ABCDEF0123456789ABCDEF", http.StatusServiceUnavailable},
		{"not-hex", strings.Repeat("g", 32), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _, c := auditPolicyFixture(t)
			n.change = func(r *sessionhttp.AuditRetentionPolicyUpdateResult) { r.AuditID = tc.id }
			h, _ := auditPolicyHandler(t, c)
			w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody))
			want := "{\"error\":\"unavailable\"}\n"
			if tc.status == http.StatusOK {
				want = "{\"policyVersion\":9007199254740994,\"auditID\":\"" + tc.id + "\"}\n"
			}
			if w.Code != tc.status || w.Body.String() != want {
				t.Fatal("audit ID", tc.id, "answered", w.Code, w.Body.String())
			}
		})
	}
}

package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/deliverytest"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestBearerIssueConstructionRefusesInvalidPolicy(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.BearerIssueConfig){
		"no tenant hosts": func(c *sessionhttp.BearerIssueConfig) { c.Network.TenantHosts = nil },
		"no duration":     func(c *sessionhttp.BearerIssueConfig) { c.MaximumDuration = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := bearerIssueConfig(t, session.BearerTransportBody)
			change(&c)
			if op, err := sessionhttp.NewBearerIssueOperation(c); !errors.Is(err, identityhttp.ErrInvalidInput) || op.Handler != nil {
				t.Fatalf("err=%v handler=%v", err, op.Handler != nil)
			}
		})
	}
}

// The operation's own handler refuses another path, method, query or host
// before the owner, below the router's guards.
func TestBearerIssueOperationRefusesEachEnvelopeStage(t *testing.T) {
	const body = `{"continuation":"cccccccccccccccccccccccccccccccc"}`
	for _, tc := range []struct {
		name        string
		mutate      func(*http.Request)
		status      int
		code, allow string
	}{
		{"other path", func(r *http.Request) { r.URL.Path = bearerIssueTestPath + "s" }, 404, "not_found", ""},
		{"other method", func(r *http.Request) { r.Method = http.MethodPut }, 405, "method_not_allowed", http.MethodPost},
		{"query", func(r *http.Request) { r.URL.RawQuery = "a=b" }, 400, "invalid_request", ""},
		{"unmapped host", func(r *http.Request) { r.Host = "other.example" }, 421, "misdirected_request", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rate := bearerIssueConfig(t, session.BearerTransportBody)
			calls := 0
			issue := c.Issue
			c.Issue = func(ctx context.Context, facts identityhttp.NetworkFacts, in session.BearerIssueRequest) (session.BearerIssueResult, error) {
				calls++
				return issue(ctx, facts, in)
			}
			op, err := sessionhttp.NewBearerIssueOperation(c)
			r := bearerIssueRequest(body)
			tc.mutate(r)
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			descriptorHandler(t, op, err).ServeHTTP(w, r)
			assertBearerIssueProtected(t, w)
			if w.Code != tc.status || w.Body.String() != `{"error":"`+tc.code+`"}`+"\n" || w.Header().Get("Allow") != tc.allow || calls != 0 || rate.calls != 0 {
				t.Fatalf("status=%d allow=%q calls=%d rate=%d body=%s", w.Code, w.Header().Get("Allow"), calls, rate.calls, w.Body.String())
			}
		})
	}
}

// Middleware that flushes or streams before the handler commits nothing the
// operation would deliver: the bearer headers never appear.
func TestBearerIssueEarlyFlushOrStreamDeliversNoBearer(t *testing.T) {
	names := map[deliverytest.Write]string{deliverytest.Flush: "flush", deliverytest.Stream: "stream", deliverytest.FlushError: "flush-error"}
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		t.Run(names[write], func(t *testing.T) {
			c, _ := bearerIssueConfig(t, session.BearerTransportResponseHeader)
			token, err := session.NewToken(32)
			if err != nil {
				t.Fatal(err)
			}
			bearer, err := session.NewBearerIssueToken(token)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := bearer.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			c.Issue = func(context.Context, identityhttp.NetworkFacts, session.BearerIssueRequest) (session.BearerIssueResult, error) {
				return session.BearerIssueResult{Bearer: bearer, ExpiresAt: c.Now().Add(time.Minute), NoStore: true, Transport: session.BearerTransportResponseHeader}, nil
			}
			w := deliverytest.NewRecorder()
			bearerIssueRouter(t, c, deliverytest.EarlyWrite("identity/session", write)...).ServeHTTP(w, bearerIssueRequest(`{"continuation":"`+strings.Repeat("c", 32)+`"}`))
			for name, values := range w.Result().Header {
				if strings.EqualFold(name, "X-Identity-Session-Bearer") || strings.EqualFold(name, "X-Identity-Session-Bearer-Expires-At") || strings.Contains(strings.Join(values, ","), wire) {
					t.Fatalf("early commit delivered bearer custody: %s", name)
				}
			}
			if strings.Contains(w.Body.String(), wire) {
				t.Fatal("early commit delivered bearer custody in the body")
			}
		})
	}
}

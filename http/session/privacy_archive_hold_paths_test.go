package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// endingHoldRate admits and, while admitting, ends the admission's context.
type endingHoldRate struct {
	archiveHoldRate
	end func()
}

func (r *endingHoldRate) AdmitPrivacyArchiveHold(ctx context.Context, facts identityhttp.NetworkFacts, operation string, actor identity.UserID) (time.Duration, error) {
	r.end()
	return r.archiveHoldRate.AdmitPrivacyArchiveHold(ctx, facts, operation, actor)
}

func TestPrivacyArchiveHoldConstructionRefusesAnUnmappedNetwork(t *testing.T) {
	_, _, c := archiveHoldFixture(t)
	c.Network.TenantHosts = nil
	op, err := sessionhttp.NewPrivacyArchiveHoldPlaceOperation(c)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || op.Handler != nil {
		t.Fatalf("err=%v handler=%v", err, op.Handler != nil)
	}
}

// Each refusal keeps its own status and code, and a native failure after
// admission keeps its own status unless the request already ended.
func TestPrivacyArchiveHoldRefusesEachStage(t *testing.T) {
	for _, tc := range []struct {
		name           string
		mutate         func(*testing.T, *archiveHoldNative, *sessionhttp.PrivacyArchiveHoldConfig, *http.Request) *http.Request
		status         int
		body           string
		natives, rates int
	}{
		{"other path", func(_ *testing.T, _ *archiveHoldNative, _ *sessionhttp.PrivacyArchiveHoldConfig, r *http.Request) *http.Request {
			r.URL.Path = "/v1/privacy-export/hold-places"
			return r
		}, 404, `{"error":"not_found"}`, 0, 0},
		{"retry key spelled with an underscore", func(_ *testing.T, _ *archiveHoldNative, _ *sessionhttp.PrivacyArchiveHoldConfig, r *http.Request) *http.Request {
			r.Header["Idempotency_Key"] = []string{"other-key"}
			return r
		}, 400, `{"error":"invalid_request"}`, 0, 0},
		{"synchronizer spelled with underscores", func(_ *testing.T, _ *archiveHoldNative, _ *sessionhttp.PrivacyArchiveHoldConfig, r *http.Request) *http.Request {
			r.Header["X_CSRF_Token"] = []string{"other-token"}
			return r
		}, 400, `{"error":"invalid_request"}`, 0, 0},
		{"synchronizer cookie", func(_ *testing.T, _ *archiveHoldNative, _ *sessionhttp.PrivacyArchiveHoldConfig, r *http.Request) *http.Request {
			r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "other-token"})
			return r
		}, 400, `{"error":"invalid_request"}`, 0, 0},
		{"session cookie in another spelling", func(_ *testing.T, _ *archiveHoldNative, _ *sessionhttp.PrivacyArchiveHoldConfig, r *http.Request) *http.Request {
			r.AddCookie(&http.Cookie{Name: "__Host-identity-session", Value: "other-session"})
			return r
		}, 400, `{"error":"invalid_request"}`, 0, 0},
		{"unparseable peer", func(_ *testing.T, _ *archiveHoldNative, _ *sessionhttp.PrivacyArchiveHoldConfig, r *http.Request) *http.Request {
			r.RemoteAddr = "not-a-peer"
			return r
		}, 503, `{"error":"unavailable"}`, 0, 0},
		{"admission ended while admitting", func(_ *testing.T, n *archiveHoldNative, c *sessionhttp.PrivacyArchiveHoldConfig, r *http.Request) *http.Request {
			rate := &endingHoldRate{archiveHoldRate: archiveHoldRate{configured: true}}
			n.admissionContext = func(ctx context.Context) context.Context {
				bounded, cancel := context.WithCancel(ctx)
				rate.end = cancel
				return bounded
			}
			c.Rate = rate
			return r
		}, 503, `{"error":"unavailable"}`, 1, 0},
		{"native refusal after admission", func(_ *testing.T, n *archiveHoldNative, _ *sessionhttp.PrivacyArchiveHoldConfig, r *http.Request) *http.Request {
			n.err = session.ErrInvalidInput
			return r
		}, 400, `{"error":"invalid_request"}`, 1, 1},
		{"native refusal after the request ended", func(_ *testing.T, n *archiveHoldNative, _ *sessionhttp.PrivacyArchiveHoldConfig, r *http.Request) *http.Request {
			ctx, cancel := context.WithCancel(r.Context())
			n.err, n.beforeReturn = identity.ForbiddenError{}, cancel
			return r.WithContext(ctx)
		}, 503, `{"error":"unavailable"}`, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := archiveHoldFixture(t)
			r := tc.mutate(t, n, &c, archiveHoldRequest(archiveHoldBody, true))
			r.RequestURI = r.URL.RequestURI()
			w := serveArchiveHold(t, archiveHoldOperation(t, c, true).Handler, r)
			if w.Code != tc.status || w.Body.String() != tc.body+"\n" || n.calls != tc.natives || rate.calls != tc.rates {
				t.Fatalf("status=%d natives=%d rates=%d body=%s", w.Code, n.calls, rate.calls, w.Body.String())
			}
		})
	}
}

package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// adminSessionListFunc lets a row script the owner's admission and answer.
type adminSessionListFunc func(context.Context, session.AdminSessionListRequest, func(context.Context, identity.UserID) error) (session.AdminSessionListResult, error)

func (f adminSessionListFunc) AdminSessionListWithAdmission(ctx context.Context, in session.AdminSessionListRequest, admit func(context.Context, identity.UserID) error) (session.AdminSessionListResult, error) {
	return f(ctx, in, admit)
}

func adminSessionListOperation(t *testing.T, c sessionhttp.AdminSessionListConfig) http.Handler {
	t.Helper()
	f, err := sessionhttp.NewAdminSessionListFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	return f.Operations()[0].Handler
}

func TestAdminSessionListConstructionRefusesAnUnmappedNetwork(t *testing.T) {
	_, _, c := adminSessionListFixture(t)
	c.Network.TenantHosts = nil
	if f, err := sessionhttp.NewAdminSessionListFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) || len(f.Operations()) != 0 {
		t.Fatalf("err=%v operations=%d", err, len(f.Operations()))
	}
}

// Each remaining refusal keeps its own status and exact body.
func TestAdminSessionListRefusesEachRemainingStage(t *testing.T) {
	const query = "targetSubjectID=target-user&limit=1"
	for _, tc := range []struct {
		name        string
		native      func(*adminSessionListPort) sessionhttp.AdminSessionListOwner
		mutate      func(*http.Request) *http.Request
		status      int
		body, allow string
		rates       int
	}{
		{"other path", nil, func(r *http.Request) *http.Request { r.URL.Path = "/v1/admin/session-lists"; return r }, 404, `{"error":"not_found"}`, "", 0},
		{"other method", nil, func(r *http.Request) *http.Request { r.Method = http.MethodPost; return r }, 405, `{"error":"method_not_allowed"}`, http.MethodGet, 0},
		{"four-digit limit", nil, func(r *http.Request) *http.Request {
			r.URL.RawQuery = "targetSubjectID=target-user&limit=1000"
			return r
		}, 400, `{"error":"invalid_request"}`, "", 0},
		{"malformed session token", nil, func(r *http.Request) *http.Request {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
			return r
		}, 400, `{"error":"invalid_request"}`, "", 0},
		{"admission context outlives the request", func(p *adminSessionListPort) sessionhttp.AdminSessionListOwner {
			return adminSessionListFunc(func(ctx context.Context, in session.AdminSessionListRequest, admit func(context.Context, identity.UserID) error) (session.AdminSessionListResult, error) {
				p.calls++
				return session.AdminSessionListResult{}, admit(context.WithoutCancel(ctx), "actual-admin")
			})
		}, nil, 503, `{"error":"unavailable"}`, "", 0},
		{"request ended by the owner", func(p *adminSessionListPort) sessionhttp.AdminSessionListOwner {
			return adminSessionListFunc(func(ctx context.Context, in session.AdminSessionListRequest, admit func(context.Context, identity.UserID) error) (session.AdminSessionListResult, error) {
				p.calls++
				if err := admit(ctx, "actual-admin"); err != nil {
					return session.AdminSessionListResult{}, err
				}
				p.cancel()
				return p.result, nil
			})
		}, nil, 503, `{"error":"unavailable"}`, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, rate, c := adminSessionListFixture(t)
			r := adminSessionListRequest(query)
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			p.cancel = cancel
			r = r.WithContext(ctx)
			if tc.native != nil {
				c.Native = tc.native(p)
			}
			if tc.mutate != nil {
				r = tc.mutate(r)
			}
			r.RequestURI = r.URL.RequestURI()
			w := adminSessionListServe(t, adminSessionListOperation(t, c), r)
			if w.Code != tc.status || w.Body.String() != tc.body+"\n" || w.Header().Get("Allow") != tc.allow || rate.calls != tc.rates {
				t.Fatalf("status=%d allow=%q rates=%d body=%s", w.Code, w.Header().Get("Allow"), rate.calls, w.Body.String())
			}
		})
	}
}

// A read that ends before its query decodes, or after its page is projected,
// answers unavailable and discloses no page.
func TestAdminSessionListEndedInsideItsWindowsIsUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name         string
		query        bool
		calls, rates int
	}{
		{"before the query decodes", true, 0, 0},
		{"after the page is projected", false, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, rate, c := adminSessionListFixture(t)
			r := adminSessionListRequest("targetSubjectID=target-user&limit=1")
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			steps := 0
			step := func() { steps++; cancel() }
			var restore func()
			if tc.query {
				restore = sessionhttp.SetAdminSessionListSteps(step, nil)
			} else {
				restore = sessionhttp.SetAdminSessionListSteps(nil, step)
			}
			defer restore()
			w := adminSessionListServe(t, adminSessionListOperation(t, c), r.WithContext(ctx))
			if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || steps != 1 || p.calls != tc.calls || rate.calls != tc.rates {
				t.Fatalf("status=%d steps=%d calls=%d rates=%d body=%s", w.Code, steps, p.calls, rate.calls, w.Body.String())
			}
		})
	}
}

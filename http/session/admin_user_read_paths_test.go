package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

type adminReadScripted struct {
	calls  int
	admits int
	actor  identity.UserID
	user   identity.User
	users  []identity.User
	cursor string
	err    error
}

func (p *adminReadScripted) admit(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
	for range p.admits {
		if err := admit(ctx, p.actor); err != nil {
			return err
		}
	}
	return nil
}

func (p *adminReadScripted) GetUserWithAdmission(ctx context.Context, _ sessionhttp.AdminUserGetInput, admit func(context.Context, identity.UserID) error) (identity.UserGetResult, error) {
	p.calls++
	if err := p.admit(ctx, admit); err != nil {
		return identity.UserGetResult{}, err
	}
	return identity.UserGetResult{User: p.user}, p.err
}

func (p *adminReadScripted) ListUsersWithAdmission(ctx context.Context, _ sessionhttp.AdminUserListInput, admit func(context.Context, identity.UserID) error) (identity.UserListResult, error) {
	p.calls++
	if err := p.admit(ctx, admit); err != nil {
		return identity.UserListResult{}, err
	}
	return identity.UserListResult{Users: p.users, NextCursor: p.cursor}, p.err
}

type adminReadCase struct {
	name   string
	target string
	change func(*http.Request, *adminReadScripted, *adminStatusRate)
	status int
	body   string
	allow  string
	retry  string
	calls  int
}

// Both administrative reads refuse every malformed route, envelope and query
// before the owner, keep the exact rate decision, hide absent and refused
// targets behind one 404, and show only users of the request's tenant within
// the requested bounds.
func TestAdminUserReadsMapEveryPath(t *testing.T) {
	target := identity.User{ID: "target-user", TenantID: "tenant-a", Status: identity.StatusActive, Version: 3}
	getOK := `{"user":{"id":"target-user","tenantID":"tenant-a","status":"active","version":3}}` + "\n"
	listOK := `{"users":[{"id":"target-user","tenantID":"tenant-a","status":"active","version":3}],"nextCursor":"next"}` + "\n"
	errBody := func(code string) string { return `{"error":"` + code + `"}` + "\n" }
	shared := func(path string) []adminReadCase {
		return []adminReadCase{
			{name: "other path", target: path + "s?userID=target-user", status: 404, body: errBody("not_found")},
			{name: "other method", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) { r.Method = http.MethodPost }, status: 405, body: errBody("method_not_allowed"), allow: "GET"},
			{name: "request body", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) { r.ContentLength = 2 }, status: 400, body: errBody("invalid_request")},
			{name: "synchronizer header", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) {
				r.Header.Set("X-CSRF-Token", adminStatusToken(2))
			}, status: 400, body: errBody("invalid_request")},
			{name: "request key header", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) {
				r.Header.Set("Idempotency-Key", adminStatusKey)
			}, status: 400, body: errBody("invalid_request")},
			{name: "cross-site fetch", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) {
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			}, status: 403, body: errBody("denied")},
			{name: "same-site fetch", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) {
				r.Header.Set("Sec-Fetch-Site", "same-site")
			}, status: 403, body: errBody("denied")},
			{name: "case-alternate session cookie", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) {
				r.AddCookie(&http.Cookie{Name: "__host-identity_session", Value: adminStatusToken(4)})
			}, status: 400, body: errBody("invalid_request")},
			{name: "unmapped host", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) { r.Host = "other.example" }, status: 421, body: errBody("misdirected_request")},
			{name: "plain http", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) { r.TLS = nil }, status: 421, body: errBody("misdirected_request")},
			{name: "no session cookie", change: func(r *http.Request, _ *adminReadScripted, _ *adminStatusRate) { r.Header.Del("Cookie") }, status: 403, body: errBody("denied")},
			{name: "rate limited", change: func(_ *http.Request, _ *adminReadScripted, rate *adminStatusRate) {
				rate.retry, rate.err = 3*time.Second, identityhttp.ErrRateLimited
			}, status: 429, body: errBody("rate_limited"), retry: "3", calls: 1},
			{name: "rate store unavailable", change: func(_ *http.Request, _ *adminReadScripted, rate *adminStatusRate) {
				rate.err = errors.New("rate store down")
			}, status: 503, body: errBody("unavailable"), calls: 1},
			{name: "invalid actor", change: func(_ *http.Request, p *adminReadScripted, _ *adminStatusRate) { p.actor = "" }, status: 503, body: errBody("unavailable"), calls: 1},
			{name: "never admitted", change: func(_ *http.Request, p *adminReadScripted, _ *adminStatusRate) { p.admits = 0 }, status: 503, body: errBody("unavailable"), calls: 1},
			{name: "absent target", change: func(_ *http.Request, p *adminReadScripted, _ *adminStatusRate) { p.err = identity.ErrUserAbsent }, status: 404, body: errBody("not_found"), calls: 1},
			{name: "refused", change: func(_ *http.Request, p *adminReadScripted, _ *adminStatusRate) { p.err = identity.ForbiddenError{} }, status: 403, body: errBody("denied"), calls: 1},
		}
	}
	for _, op := range []struct {
		path, query, ok string
		get             bool
		specific        []adminReadCase
	}{
		{"/v1/user/get", "?userID=target-user", getOK, true, []adminReadCase{
			{name: "ok", status: 200, body: getOK, calls: 1},
			{name: "no userID", target: "/v1/user/get", status: 400, body: errBody("invalid_request")},
			{name: "extra parameter", target: "/v1/user/get?userID=target-user&limit=1", status: 400, body: errBody("invalid_request")},
			{name: "other user returned", change: func(_ *http.Request, p *adminReadScripted, _ *adminStatusRate) { p.user.ID = "other-user" }, status: 503, body: errBody("unavailable"), calls: 1},
		}},
		{"/v1/user/list", "?status=active&limit=2", listOK, false, []adminReadCase{
			{name: "ok", status: 200, body: listOK, calls: 1},
			{name: "zero limit", target: "/v1/user/list?status=active&limit=0", status: 400, body: errBody("invalid_request")},
			{name: "over limit", target: "/v1/user/list?status=active&limit=101", status: 400, body: errBody("invalid_request")},
			{name: "padded limit", target: "/v1/user/list?status=active&limit=07", status: 400, body: errBody("invalid_request")},
			{name: "no status", target: "/v1/user/list?limit=2", status: 400, body: errBody("invalid_request")},
			{name: "seventeen statuses", target: "/v1/user/list?limit=2&status=" + strings.TrimSuffix(strings.Repeat("active,", 17), ","), status: 400, body: errBody("invalid_request")},
			{name: "unknown parameter", target: "/v1/user/list?status=active&limit=2&sort=id", status: 400, body: errBody("invalid_request")},
			{name: "repeated parameter", target: "/v1/user/list?status=active&limit=2&limit=3", status: 400, body: errBody("invalid_request")},
			{name: "kind without identifier", target: "/v1/user/list?status=active&limit=2&identifierKind=email", status: 400, body: errBody("invalid_request")},
			{name: "empty cursor", target: "/v1/user/list?status=active&limit=2&cursor=", status: 400, body: errBody("invalid_request")},
			{name: "more users than limit", change: func(_ *http.Request, p *adminReadScripted, _ *adminStatusRate) {
				p.users = []identity.User{target, target, target}
			}, status: 503, body: errBody("unavailable"), calls: 1},
			{name: "oversized cursor returned", change: func(_ *http.Request, p *adminReadScripted, _ *adminStatusRate) { p.cursor = strings.Repeat("c", 1025) }, status: 503, body: errBody("unavailable"), calls: 1},
			{name: "foreign tenant user", change: func(_ *http.Request, p *adminReadScripted, _ *adminStatusRate) {
				p.users = []identity.User{{ID: "x", TenantID: "tenant-b", Status: identity.StatusActive, Version: 1}}
			}, status: 503, body: errBody("unavailable"), calls: 1},
		}},
	} {
		for _, tc := range append(shared(op.path), op.specific...) {
			t.Run(op.path+"/"+tc.name, func(t *testing.T) {
				_, rate, status := adminStatusFixture(t)
				port := &adminReadScripted{admits: 1, actor: "actual-admin", user: target, users: []identity.User{target}, cursor: "next"}
				feature, err := sessionhttp.NewAdminUserReadFeature(sessionhttp.AdminUserReadConfig{
					Network: status.Network, OriginalCookieName: status.OriginalCookieName, Native: port, Rate: rate, MaximumDuration: time.Second, Get: op.get, List: !op.get,
				})
				if err != nil {
					t.Fatal(err)
				}
				requestTarget := tc.target
				if requestTarget == "" {
					requestTarget = op.path + op.query
				}
				r := adminReadRequest(requestTarget)
				if tc.change != nil {
					tc.change(r, port, rate)
				}
				w := httptest.NewRecorder()
				feature.Operations()[0].Handler.ServeHTTP(w, r)
				if w.Code != tc.status || w.Body.String() != tc.body || w.Header().Get("Allow") != tc.allow || w.Header().Get("Retry-After") != tc.retry ||
					port.calls != tc.calls || w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 {
					t.Fatalf("status=%d calls=%d allow=%q retry=%q body=%q", w.Code, port.calls, w.Header().Get("Allow"), w.Header().Get("Retry-After"), w.Body.String())
				}
			})
		}
	}
}

package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

type adminReadPort struct {
	calls int
	get   sessionhttp.AdminUserGetInput
	list  sessionhttp.AdminUserListInput
	user  identity.UserGetResult
	page  identity.UserListResult
	err   error
}

func (p *adminReadPort) GetUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserGetInput, admit func(context.Context, identity.UserID) error) (identity.UserGetResult, error) {
	p.calls++
	p.get = input
	if err := admit(ctx, "actual-admin"); err != nil {
		return identity.UserGetResult{}, err
	}
	return p.user, p.err
}

func (p *adminReadPort) ListUsersWithAdmission(ctx context.Context, input sessionhttp.AdminUserListInput, admit func(context.Context, identity.UserID) error) (identity.UserListResult, error) {
	p.calls++
	p.list = input
	if err := admit(ctx, "actual-admin"); err != nil {
		return identity.UserListResult{}, err
	}
	return p.page, p.err
}

func adminReadRequest(target string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: adminStatusToken(3)})
	return r
}

func TestAdminUserReadEnumerationSafeAndBounded(t *testing.T) {
	_, rate, status := adminStatusFixture(t)
	target := identity.User{ID: "target-user", TenantID: "tenant-a", Status: identity.StatusActive, Version: 3}
	port := &adminReadPort{user: identity.UserGetResult{User: target}, page: identity.UserListResult{Users: []identity.User{target}, NextCursor: "next-page"}}
	feature, err := sessionhttp.NewAdminUserReadFeature(sessionhttp.AdminUserReadConfig{
		Network: status.Network, OriginalCookieName: status.OriginalCookieName, Native: port, Rate: rate, MaximumDuration: time.Second, Get: true, List: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	h, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	w := serveAdminStatus(t, h, adminReadRequest("/v1/user/get?userID=target-user"))
	var got struct {
		User struct {
			ID      identity.UserID `json:"id"`
			Version uint64          `json:"version"`
		} `json:"user"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.User.ID != "target-user" || got.User.Version != 3 || rate.operation != "identity.user.get" || port.get.UserID != "target-user" || port.get.TenantID != "tenant-a" {
		t.Fatal("administrative get", w.Code, w.Body.String())
	}
	// Absence, a foreign tenant and a refused target share one response.
	port.err = identity.ErrUserAbsent
	absent := serveAdminStatus(t, h, adminReadRequest("/v1/user/get?userID=unknown-user"))
	if absent.Code != 404 || absent.Body.String() != "{\"error\":\"not_found\"}\n" {
		t.Fatal("absent user was not an enumeration-safe 404", absent.Code, absent.Body.String())
	}
	port.err = nil
	port.user.User.TenantID = "tenant-b"
	if code := serveAdminStatus(t, h, adminReadRequest("/v1/user/get?userID=target-user")).Code; code != 503 {
		t.Fatal("get disclosed a user from another tenant", code)
	}
	port.user.User = target
	w = serveAdminStatus(t, h, adminReadRequest("/v1/user/list?status=active,suspended&limit=10&cursor=abc"))
	var page struct {
		Users      []map[string]any `json:"users"`
		NextCursor string           `json:"nextCursor"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Users) != 1 || len(page.Users[0]) != 4 || page.NextCursor != "next-page" || rate.operation != "identity.user.list" {
		t.Fatal("administrative list", w.Code, w.Body.String())
	}
	if port.list.Limit != 10 || len(port.list.Filters.Statuses) != 2 || port.list.Cursor != "abc" || port.list.Filters.IdentifierKind != "" {
		t.Fatal("list changed the canonical query")
	}
	port.page.Users = append(port.page.Users, identity.User{ID: "other", TenantID: "tenant-b", Status: identity.StatusActive, Version: 1})
	if code := serveAdminStatus(t, h, adminReadRequest("/v1/user/list?status=active&limit=10")).Code; code != 503 {
		t.Fatal("list disclosed a user from another tenant", code)
	}
	port.page.Users = port.page.Users[:1]
	rate.err, rate.retry = identityhttp.ErrRateLimited, 7*time.Second
	if w := serveAdminStatus(t, h, adminReadRequest("/v1/user/get?userID=target-user")); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "7" {
		t.Fatal("exhausted rate.admin did not limit get", w.Code)
	}
	rate.err, rate.retry = nil, 0
	calls := port.calls
	for _, bad := range []string{
		"/v1/user/get",
		"/v1/user/get?userID=a&userID=b",
		"/v1/user/get?userID=target-user&extra=1",
		"/v1/user/list?limit=10",
		"/v1/user/list?status=active",
		"/v1/user/list?status=active&limit=0",
		"/v1/user/list?status=active&limit=101",
		"/v1/user/list?status=active&limit=010",
		"/v1/user/list?status=active&limit=10&identifierKind=email",
		"/v1/user/list?status=active&limit=10&cursor=",
		"/v1/user/list?status=active&limit=10&tenantID=tenant-b",
		"/v1/user/list?status=active&status=suspended&limit=10",
	} {
		if code := serveAdminStatus(t, h, adminReadRequest(bad)).Code; code != 400 {
			t.Fatal("read admitted a malformed query", bad, code)
		}
	}
	r := adminReadRequest("/v1/user/get?userID=target-user")
	r.Header.Set("X-CSRF-Token", adminStatusToken(2))
	if code := serveAdminStatus(t, h, r).Code; code != 400 {
		t.Fatal("read accepted a CSRF channel", code)
	}
	if port.calls != calls {
		t.Fatal("malformed read reached the owner")
	}
	rateCalls := rate.calls
	for _, site := range []string{"cross-site", "same-site", "unknown"} {
		r = adminReadRequest("/v1/user/get?userID=target-user")
		r.Header.Set("Sec-Fetch-Site", site)
		if code := serveAdminStatus(t, h, r).Code; code != 403 {
			t.Fatal("read admitted a non-same-origin browser fetch", site, code)
		}
	}
	if rate.calls != rateCalls || port.calls != calls {
		t.Fatal("cross-site read spent the administrator quota or reached the owner")
	}
	for _, site := range []string{"same-origin", "none"} {
		r = adminReadRequest("/v1/user/get?userID=target-user")
		r.Header.Set("Sec-Fetch-Site", site)
		if code := serveAdminStatus(t, h, r).Code; code != 200 {
			t.Fatal("read refused a same-origin or user-initiated fetch", site, code)
		}
	}
	calls = port.calls
	r = adminReadRequest("/v1/user/get?userID=target-user")
	r.Header.Del("Cookie")
	if code := serveAdminStatus(t, h, r).Code; code != 403 {
		t.Fatal("read without the original cookie was not denied", code)
	}
	if port.calls != calls {
		t.Fatal("malformed or unauthenticated read reached the owner")
	}
	ops := document.Operations()
	if len(ops) != 2 {
		t.Fatal("read metadata")
	}
	for _, op := range ops {
		if op.Record.Idempotency != "read" || op.Record.RatePolicy != "rate.admin" || op.Route.Method != http.MethodGet {
			t.Fatal("read operation metadata", op.Record.OperationID)
		}
	}
}

//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

// The administrator reads one user and pages the directory over the shared
// rate.admin quota. Unknown, foreign-tenant and refused users share one 404.
func TestReferencePostgresAuthenticatedUserGetListHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		userStatusAdministration: true, userStatusHTTP: true, userReadHTTP: true,
	}, true)
}

func configureReferenceUserRead(c *reference.StoreConfiguration) {
	c.UserStatusAdministration.Directory = &identity.UserListConfig{
		CursorKey: [32]byte{0xd1}, CursorTTL: 5 * time.Minute,
		ValidateCanonicalIdentifier: func(ctx context.Context, kind identity.IdentifierKind, _ string) error {
			if !kind.Valid() {
				return identity.InvalidInputError{Field: "identifier_kind"}
			}
			return ctx.Err()
		},
	}
	c.HTTPUserStatusAdministration.Get, c.HTTPUserStatusAdministration.List = true, true
}

func proveReferenceUserReadHTTP(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, features reference.FeatureSet, policy *referenceUserStatusAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "read-http-administrator")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "read-http-unauthorized")
	other := organizationHumanFromSession(t, ctx, sessions, otherCookies, otherCSRF)
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "read-http-target")
	policy.actor = actor.user
	var lastRetryAfter string
	read := func(path string, query url.Values, cookies []*http.Cookie) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path+"?"+query.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(io.LimitReader(response.Body, 65537))
		_ = response.Body.Close()
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || bytes.Contains(data, []byte(actorCSRF)) {
			t.Fatal("read HTTPS response violated metadata-only custody")
		}
		lastRetryAfter = response.Header.Get("Retry-After")
		return response.StatusCode, data
	}
	get := func(user identity.UserID, cookies []*http.Cookie) (int, []byte) {
		return read("/v1/user/get", url.Values{"userID": {string(user)}}, cookies)
	}
	code, data := get(target.user, actorCookies)
	var got struct {
		User struct {
			ID       identity.UserID   `json:"id"`
			TenantID identity.TenantID `json:"tenantID"`
			Status   identity.Status   `json:"status"`
			Version  uint64            `json:"version"`
		} `json:"user"`
	}
	if code != 200 || json.Unmarshal(data, &got) != nil || got.User.ID != target.user || got.User.TenantID != otpTenant || got.User.Status != identity.StatusActive || got.User.Version < 1 {
		t.Fatal("administrator could not get a user over HTTPS", code, string(data))
	}
	// A canonical ID that names nobody, a user that exists only in another
	// tenant and a target the policy refuses are indistinguishable.
	unknownID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	code, unknown := get(identity.UserID(unknownID), actorCookies)
	if code != 404 {
		t.Fatal("unknown user was not a 404", code, string(unknown))
	}
	foreignID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('read-http-foreign-tenant',$1,'active',1)`, string(foreignID)); err != nil {
		t.Fatal("seed foreign-tenant user", err)
	}
	if code, foreign := get(identity.UserID(foreignID), actorCookies); code != 404 || !bytes.Equal(foreign, unknown) {
		t.Fatal("foreign-tenant user was distinguishable from an unknown user", code, string(foreign))
	}
	policy.deniedRead.Store(target.user)
	if code, refused := get(target.user, actorCookies); code != 404 || !bytes.Equal(refused, unknown) {
		t.Fatal("refused target was distinguishable from an unknown user", code, string(refused))
	}
	if code, refused := get(target.user, otherCookies); code != 404 || !bytes.Equal(refused, unknown) {
		t.Fatal("non-administrator read was distinguishable from an unknown user", code)
	}
	if code, _ := get(target.user, target.cookies); code != 403 {
		t.Fatal("ordinary session without fresh TOTP read a user", code)
	}
	// Paging walks the whole tenant once; the refused target and the
	// foreign-tenant user never appear.
	seen := map[identity.UserID]bool{}
	cursor, issued := "", ""
	for page := 0; ; page++ {
		query := url.Values{"status": {"active"}, "limit": {"2"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		code, data := read("/v1/user/list", query, actorCookies)
		var out struct {
			Users []struct {
				ID       identity.UserID   `json:"id"`
				TenantID identity.TenantID `json:"tenantID"`
			} `json:"users"`
			NextCursor string `json:"nextCursor"`
		}
		if code != 200 || json.Unmarshal(data, &out) != nil || len(out.Users) > 2 || page > 50 {
			t.Fatal("administrator could not page users over HTTPS", code, string(data))
		}
		for _, u := range out.Users {
			if u.TenantID != otpTenant || seen[u.ID] || u.ID == target.user || string(u.ID) == string(foreignID) {
				t.Fatal("list disclosed a refused, foreign or repeated user")
			}
			seen[u.ID] = true
		}
		if out.NextCursor == "" {
			break
		}
		if issued == "" {
			issued = out.NextCursor
		}
		cursor = out.NextCursor
	}
	if !seen[actor.user] || len(seen) < 2 {
		t.Fatal("list omitted visible users", len(seen))
	}
	policy.deniedRead.Store(identity.UserID(""))
	// A real cursor issued to one administrator is bound to that viewer:
	// another administrator, admitted by the same policy, cannot replay it.
	if issued == "" {
		t.Fatal("paging issued no continuation to replay")
	}
	policy.actor = other.user
	if code, _ := read("/v1/user/list", url.Values{"status": {"active"}, "limit": {"2"}, "cursor": {issued}}, otherCookies); code != 400 {
		t.Fatal("another administrator replayed an issued cursor", code)
	}
	if code, _ := read("/v1/user/list", url.Values{"status": {"active"}, "limit": {"2"}}, otherCookies); code != 200 {
		t.Fatal("the second administrator could not list on its own", code)
	}
	policy.actor = actor.user
	if code, _ := read("/v1/user/list", url.Values{"status": {"active"}, "limit": {"2"}}, otherCookies); code != 403 {
		t.Fatal("non-administrator listed the directory", code)
	}
	if code, _ := read("/v1/user/list", url.Values{"status": {"active"}, "limit": {"2"}, "cursor": {"forged"}}, actorCookies); code != 400 {
		t.Fatal("forged cursor was admitted", code)
	}
	// Every admitted read charges rate.admin; exhausting it yields a bounded
	// 429. A loaded backend may time out one admission without effect.
	for range 64 {
		code, data := get(target.user, actorCookies)
		if code == 200 {
			continue
		}
		if code == http.StatusServiceUnavailable && lastRetryAfter == "" {
			continue
		}
		seconds, err := strconv.Atoi(lastRetryAfter)
		if code != http.StatusTooManyRequests || err != nil || seconds < 1 || seconds > 3600 || !bytes.Contains(data, []byte(`"rate_limited"`)) {
			t.Fatal("exhausted read quota did not return a bounded 429", code, lastRetryAfter, string(data))
		}
		return
	}
	t.Fatal("read quota never limited the administrator")
}

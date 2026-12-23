//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// Genuine administrator, non-administrator and target accounts; the native
// keyed status owner, revocation cascade and quota are the graph's own.
func TestReferencePostgresAuthenticatedKeyedUserSuspendRestoreHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		userStatusAdministration: true, userStatusHTTP: true, userSuspensionHTTP: true,
	}, true)
}

func proveReferenceUserSuspensionHTTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, _ reference.StoreConfiguration, policy *referenceUserStatusAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "suspend-http-administrator")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "suspend-http-unauthorized")
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "suspend-http-target")
	policy.actor, policy.target = actor.user, target.user
	var lastRetryAfter string
	invoke := func(path string, body any, cookies []*http.Cookie, csrf, key string) (int, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("X-CSRF-Token", csrf)
		request.Header.Set("Idempotency-Key", key)
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("suspension HTTPS transport unavailable", err)
		}
		data, _ := io.ReadAll(io.LimitReader(response.Body, 16385))
		_ = response.Body.Close()
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || bytes.Contains(data, []byte(actorCSRF)) || bytes.Contains(data, []byte(key)) {
			t.Fatal("suspension HTTPS response violated metadata-only custody")
		}
		lastRetryAfter = response.Header.Get("Retry-After")
		return response.StatusCode, data
	}
	status := func() identity.Status {
		t.Helper()
		var s string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT status FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return identity.Status(s)
	}
	oldToken, _ := session.ParseToken(target.cookies[0].Value)
	oldCredential, _ := session.NewCredential(session.CredentialCookie, oldToken)
	authenticated := func(credential session.Credential) bool {
		t.Helper()
		current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		return err == nil && current.Authenticated
	}
	expiry := func() (time.Time, string) {
		t.Helper()
		var reason string
		var until *time.Time
		if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(status_reason,''), status_expires_at FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&reason, &until); err != nil {
			t.Fatal(err)
		}
		if until == nil {
			return time.Time{}, reason
		}
		return *until, reason
	}
	var receipt referenceUserStatusHTTPReceipt
	// The policy caps suspension at one hour: a longer expiry is refused
	// before any effect, a bounded one is persisted exactly.
	tooLong := map[string]any{"userID": target.user, "reason": "security", "expiresAt": time.Now().Add(2 * time.Hour).UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)}
	if code, _ := invoke("/v1/user/suspend", tooLong, actorCookies, actorCSRF, "suspend-too-long"); code != 400 || status() != identity.StatusActive {
		t.Fatal("suspension beyond MaximumSuspension was admitted", code)
	}
	until := time.Now().Add(30 * time.Minute).UTC().Truncate(time.Microsecond)
	suspend := map[string]any{"userID": target.user, "reason": "security", "expiresAt": until.Format(time.RFC3339Nano)}
	if code, _ := invoke("/v1/user/suspend", suspend, actorCookies, otherCSRF, "suspend-wrong-csrf"); code != 403 || status() != identity.StatusActive {
		t.Fatal("wrong-CSRF suspend admitted", code)
	}
	if code, _ := invoke("/v1/user/suspend", suspend, otherCookies, otherCSRF, "suspend-unauthorized"); code != 403 || status() != identity.StatusActive {
		t.Fatal("non-administrator suspended a user", code)
	}
	code, suspended := invoke("/v1/user/suspend", suspend, actorCookies, actorCSRF, "suspend-http")
	if code != 200 || json.Unmarshal(suspended, &receipt) != nil || receipt.User.Status != identity.StatusSuspended || receipt.CommitOutcome != "committed" || receipt.Revocation.Status != "pending" || status() != identity.StatusSuspended {
		t.Fatal("administrator could not suspend over HTTPS", code, string(suspended))
	}
	if stored, reason := expiry(); !stored.Equal(until) || reason != "security" {
		t.Fatal("suspension did not persist its exact expiry and reason", stored, reason)
	}
	if authenticated(oldCredential) {
		t.Fatal("suspension left the target's session authenticated")
	}
	if code, replay := invoke("/v1/user/suspend", suspend, actorCookies, actorCSRF, "suspend-http"); code != 200 || !bytes.Equal(replay, suspended) {
		t.Fatal("keyed suspend retry changed the original receipt", code)
	}
	if code, _ := invoke("/v1/user/suspend", map[string]any{"userID": target.user, "reason": "reviewed"}, actorCookies, actorCSRF, "suspend-http"); code != 409 {
		t.Fatal("changed suspend intent under the same key did not conflict", code)
	}
	// A suspension is not a ban: unban cannot lift it.
	if code, _ := invoke("/v1/admin/user-unban", map[string]any{"userID": target.user, "expectedVersion": receipt.User.Version}, actorCookies, actorCSRF, "suspend-not-ban"); code != 403 || status() != identity.StatusSuspended {
		t.Fatal("unban lifted a suspension", code)
	}
	if code, _ := invoke("/v1/user/restore", map[string]any{"userID": target.user, "expectedVersion": receipt.User.Version - 1}, actorCookies, actorCSRF, "restore-stale"); code != 409 || status() != identity.StatusSuspended {
		t.Fatal("stale restore version did not conflict", code)
	}
	code, restored := invoke("/v1/user/restore", map[string]any{"userID": target.user, "expectedVersion": receipt.User.Version}, actorCookies, actorCSRF, "restore-http")
	var after referenceUserStatusHTTPReceipt
	if code != 200 || json.Unmarshal(restored, &after) != nil || after.User.Status != identity.StatusActive || after.User.Version != receipt.User.Version+1 || status() != identity.StatusActive {
		t.Fatal("administrator could not restore over HTTPS", code, string(restored))
	}
	if code, replay := invoke("/v1/user/restore", map[string]any{"userID": target.user, "expectedVersion": receipt.User.Version}, actorCookies, actorCSRF, "restore-http"); code != 200 || !bytes.Equal(replay, restored) {
		t.Fatal("keyed restore retry changed the original receipt", code)
	}
	if authenticated(oldCredential) {
		t.Fatal("restore revived the pre-suspension session")
	}
	// Restore cannot lift a ban either.
	code, banned := invoke("/v1/admin/user-ban", map[string]any{"userID": target.user, "reason": "security"}, actorCookies, actorCSRF, "ban-after-restore")
	var ban referenceUserStatusHTTPReceipt
	if code != 200 || json.Unmarshal(banned, &ban) != nil || ban.User.Status != identity.StatusBanned {
		t.Fatal("ban after restore", code)
	}
	if code, _ := invoke("/v1/user/restore", map[string]any{"userID": target.user, "expectedVersion": ban.User.Version}, actorCookies, actorCSRF, "restore-not-unban"); code != 403 || status() != identity.StatusBanned {
		t.Fatal("restore lifted a ban", code)
	}
	// Every admitted call, replays included, charges the shared rate.admin
	// actor budget; exhausting it yields a bounded 429 with no effect.
	for range 64 {
		code, data := invoke("/v1/user/suspend", suspend, actorCookies, actorCSRF, "suspend-http")
		if code == 200 && bytes.Equal(data, suspended) {
			continue
		}
		var limited struct {
			CommitOutcome string `json:"commitOutcome"`
			Error         string `json:"error"`
		}
		// A loaded backend may time out one admission; that is metadata-only
		// and must not count as the limit, which still has to appear.
		if code == http.StatusServiceUnavailable && json.Unmarshal(data, &limited) == nil && limited.CommitOutcome == "none" && limited.Error == "unavailable" && lastRetryAfter == "" {
			continue
		}
		seconds, err := strconv.Atoi(lastRetryAfter)
		if code != http.StatusTooManyRequests || err != nil || seconds < 1 || seconds > 3600 || json.Unmarshal(data, &limited) != nil || limited.CommitOutcome != "none" || limited.Error != "rate_limited" || status() != identity.StatusBanned {
			t.Fatal("exhausted suspend quota did not return a bounded 429", code, lastRetryAfter, string(data))
		}
		return
	}
	t.Fatal("suspend quota never limited the administrator")
}

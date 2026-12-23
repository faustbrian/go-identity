//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// The server derives the new user's ID from the request key's CommandID; the
// same administrator, quota and native field enforcement as update-admin
// apply, over the registration schema.
func TestReferencePostgresAuthenticatedKeyedUserCreateHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		userStatusAdministration: true, userStatusHTTP: true, userCreateHTTP: true,
	}, true)
}

func configureReferenceUserCreate(c *reference.StoreConfiguration) {
	configureReferenceUserUpdateAdmin(c)
	create := *c.UserStatusAdministration.UpdateAdmin
	c.UserStatusAdministration.Create = &create
	c.UserStatusAdministration.CreateUserIDKey = [32]byte{0xc1}
	c.HTTPUserStatusAdministration.Create = true
}

// rotateReferenceUserCreateKey recomposes the same graph with a new
// CreateUserIDKey and hands the HTTPS origin to it.
func rotateReferenceUserCreateKey(t *testing.T, ctx context.Context, c *reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, selectHandler func(http.Handler)) {
	t.Helper()
	administration := *c.UserStatusAdministration
	administration.CreateUserIDKey = [32]byte{0xc2}
	c.UserStatusAdministration = &administration
	stores, err := reference.ComposeStores(*c, deps)
	if err != nil {
		t.Fatal("recompose graph after creation key rotation", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workerSet, err := reference.ComposeWorkers(stores, providers, workers...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workerSet)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize graph after creation key rotation", err)
	}
	server, err := reference.NewServer(serverConfig, deps, features)
	if err != nil {
		t.Fatal("compose HTTPS after creation key rotation", err)
	}
	selectHandler(server.Handler())
}

func proveReferenceUserCreateHTTP(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, features reference.FeatureSet, policy *referenceUserStatusAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string, rotate func()) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "create-http-administrator")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "create-http-unauthorized")
	policy.actor = actor.user
	invoke := func(body any, cookies []*http.Cookie, csrf, key string) (int, []byte) {
		t.Helper()
		wire, _ := json.Marshal(body)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/user/create", bytes.NewReader(wire))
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
			t.Fatal(err)
		}
		data, _ := io.ReadAll(io.LimitReader(response.Body, 16385))
		_ = response.Body.Close()
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || bytes.Contains(data, []byte("vip")) || bytes.Contains(data, []byte(actorCSRF)) {
			t.Fatal("create HTTPS response disclosed custody or field values")
		}
		return response.StatusCode, data
	}
	users := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.users WHERE tenant_id=$1`, otpTenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	stored := func(user identity.UserID) (string, uint64, map[string]string) {
		t.Helper()
		var status string
		var version uint64
		var document []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT u.status,u.version::bigint,a.document FROM identity.users u JOIN identity.user_attributes a ON a.tenant_id=u.tenant_id AND a.user_id=u.user_id WHERE u.tenant_id=$1 AND u.user_id=$2`, otpTenant, string(user)).Scan(&status, &version, &document); err != nil {
			t.Fatal("created user row", err)
		}
		tags, ok := decodeReferenceStringAttributes(document)
		if !ok {
			t.Fatal("created attribute document is not the native string grammar")
		}
		return status, version, tags
	}
	type receipt struct {
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		User          struct {
			ID       identity.UserID   `json:"id"`
			TenantID identity.TenantID `json:"tenantID"`
			Status   identity.Status   `json:"status"`
			Version  uint64            `json:"version"`
		} `json:"user"`
	}
	field := func(name, value string) []map[string]any {
		return []map[string]any{{"name": name, "kind": "string", "value": value}}
	}
	body := map[string]any{"schemaVersion": 1, "fields": field("admin_tag", "vip")}
	ordinary := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "create-http-ordinary")
	before := users()
	if code, _ := invoke(body, actorCookies, otherCSRF, "create-wrong-csrf"); code != 403 {
		t.Fatal("wrong-CSRF create admitted", code)
	}
	if code, _ := invoke(body, otherCookies, otherCSRF, "create-unauthorized"); code != 403 {
		t.Fatal("non-administrator created a user", code)
	}
	// An ordinary authenticated user without the administrator's TOTP
	// session is refused before any key is resolved.
	if code, _ := invoke(body, ordinary.cookies, ordinary.csrf, "create-ordinary"); code != 403 {
		t.Fatal("ordinary authenticated user created a user", code)
	}
	if code, _ := invoke(map[string]any{"schemaVersion": 1, "fields": field("self_tag", "vip")}, actorCookies, actorCSRF, "create-self-field"); code != 403 {
		t.Fatal("administrator set a self-only field at creation", code)
	}
	if code, _ := invoke(map[string]any{"schemaVersion": 2, "fields": field("admin_tag", "vip")}, actorCookies, actorCSRF, "create-schema"); code != 400 {
		t.Fatal("create admitted an unselected schema version", code)
	}
	if users() != before {
		t.Fatal("denied create added a user")
	}
	// A denial of the derived target lands after the key is resolved and
	// before the native creation: nothing is created, and the same key
	// succeeds once the policy admits the target.
	policy.denyCreatedTarget.Store(true)
	if code, _ := invoke(body, actorCookies, actorCSRF, "create-http"); code != 403 || users() != before {
		t.Fatal("denied derived target was created", code)
	}
	policy.denyCreatedTarget.Store(false)
	code, created := invoke(body, actorCookies, actorCSRF, "create-http")
	var first receipt
	if code != 200 || json.Unmarshal(created, &first) != nil || first.CommitOutcome != "committed" || first.User.TenantID != otpTenant || first.User.Status != identity.StatusActive || first.User.Version != 1 {
		t.Fatal("administrator could not create over HTTPS", code, string(created))
	}
	if _, err := identity.ParseSubjectID(string(first.User.ID)); err != nil || string(first.User.ID) == string(first.CommandID) {
		t.Fatal("created user ID is not a distinct canonical server ID")
	}
	if status, version, tags := stored(first.User.ID); status != "active" || version != 1 || tags["admin_tag"] != "vip" || tags["self_tag"] != "unset" || users() != before+1 {
		// self_tag is self-only with a default: the server applies it without
		// the administrator's field write authorization.
		t.Fatal("create did not persist exactly one initial user with its field and default", status, version, tags)
	}
	if code, replay := invoke(body, actorCookies, actorCSRF, "create-http"); code != 200 || !bytes.Equal(replay, created) || users() != before+1 {
		t.Fatal("keyed create retry changed the original receipt or created again", code)
	}
	if code, _ := invoke(map[string]any{"schemaVersion": 1, "fields": field("admin_tag", "gold")}, actorCookies, actorCSRF, "create-http"); code != 409 || users() != before+1 {
		t.Fatal("changed body under the same key did not conflict", code)
	}
	// Rotating the ID key changes the ID the same CommandID derives: a retry
	// of a key first used under the old key conflicts and never creates a
	// second user. New keys create under the new derivation.
	rotate()
	if code, data := invoke(body, actorCookies, actorCSRF, "create-http"); code != 409 || users() != before+1 {
		t.Fatal("retry across a creation key rotation did not conflict", code, string(data))
	}
	code, rotated := invoke(body, actorCookies, actorCSRF, "create-after-rotation")
	var second receipt
	if code != 200 || json.Unmarshal(rotated, &second) != nil || second.User.ID == first.User.ID || second.User.Version != 1 || users() != before+2 {
		t.Fatal("create under the rotated key failed", code, string(rotated))
	}
}

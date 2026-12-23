//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

// The signup schema gains an administrator-writable and a self-only field;
// registration and administrative updates select the same immutable schema.
func TestReferencePostgresAuthenticatedKeyedUserUpdateAdminHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		userStatusAdministration: true, userStatusHTTP: true, userUpdateAdminHTTP: true,
	}, true)
}

func configureReferenceUserUpdateAdmin(c *reference.StoreConfiguration) {
	schema := c.PasswordSignup.Native.FieldSchema
	schema.Fields = slices.Clone(schema.Fields)
	for _, f := range []struct {
		name  string
		write identity.FieldAuthorization
	}{{"admin_tag", identity.FieldWriteAdministrator}, {"self_tag", identity.FieldWriteSelf}} {
		schema.Fields = append(schema.Fields, identity.FieldPolicy{Name: f.name, Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: f.write, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1, Default: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "unset"}}})
	}
	c.PasswordSignup.Native.FieldSchema = schema
	query := c.UserStatusAdministration.Status.Query
	c.UserStatusAdministration.UpdateAdmin = &identity.UserCreationConfig{Query: query, Schema: schema,
		Normalize: func(ctx context.Context, _ identity.NormalizationPolicy, v identity.AttributeScalar) (identity.AttributeScalar, error) {
			return v, ctx.Err()
		},
		ValidateValue: func(ctx context.Context, _ identity.FieldPolicy, _ identity.AttributeValue) error { return ctx.Err() }}
	c.HTTPUserStatusAdministration.UpdateAdmin = true
}

func proveReferenceUserUpdateAdminHTTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, policy *referenceUserStatusAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "update-http-administrator")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "update-http-unauthorized")
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "update-http-target")
	policy.actor, policy.target = actor.user, target.user
	invoke := func(body any, cookies []*http.Cookie, csrf, key string) (int, []byte) {
		t.Helper()
		wire, _ := json.Marshal(body)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/user/update-admin", bytes.NewReader(wire))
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
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || bytes.Contains(data, []byte("vip")) {
			t.Fatal("update HTTPS response disclosed custody or field values")
		}
		return response.StatusCode, data
	}
	// The attribute document is the native encoding; the oracle only asks
	// whether the stored document now carries the written value.
	row := func() (uint64, string) {
		t.Helper()
		var version uint64
		var vip, gold bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT u.version::bigint,coalesce(position('vip'::bytea in a.document)>0,false),coalesce(position('gold'::bytea in a.document)>0,false) FROM identity.users u LEFT JOIN identity.user_attributes a ON a.tenant_id=u.tenant_id AND a.user_id=u.user_id WHERE u.tenant_id=$1 AND u.user_id=$2`, otpTenant, string(target.user)).Scan(&version, &vip, &gold); err != nil {
			t.Fatal("target user row", err)
		}
		switch {
		case gold:
			return version, "gold"
		case vip:
			return version, "vip"
		}
		return version, ""
	}
	version, before := row()
	field := func(name, value string) []map[string]any {
		return []map[string]any{{"name": name, "kind": "string", "value": value}}
	}
	body := map[string]any{"userID": target.user, "expectedVersion": version, "fields": field("admin_tag", "vip")}
	if code, _ := invoke(body, actorCookies, otherCSRF, "update-wrong-csrf"); code != 403 {
		t.Fatal("wrong-CSRF update admitted", code)
	}
	if code, _ := invoke(body, otherCookies, otherCSRF, "update-unauthorized"); code != 403 {
		t.Fatal("non-administrator updated a user", code)
	}
	if code, _ := invoke(map[string]any{"userID": target.user, "expectedVersion": version, "fields": field("self_tag", "vip")}, actorCookies, actorCSRF, "update-self-field"); code != 403 {
		t.Fatal("administrator wrote a self-only field", code)
	}
	if v, tag := row(); v != version || tag != before {
		t.Fatal("denied update changed the user")
	}
	code, updated := invoke(body, actorCookies, actorCSRF, "update-http")
	var receipt struct {
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		User          struct {
			ID      identity.UserID `json:"id"`
			Status  identity.Status `json:"status"`
			Version uint64          `json:"version"`
		} `json:"user"`
	}
	if code != 200 || json.Unmarshal(updated, &receipt) != nil || receipt.CommitOutcome != "committed" || receipt.User.ID != target.user || receipt.User.Version != version+1 {
		t.Fatal("administrator could not update over HTTPS", code, string(updated))
	}
	if v, tag := row(); v != version+1 || tag != "vip" {
		t.Fatal("update did not persist the field and one version", v, tag)
	}
	if code, replay := invoke(body, actorCookies, actorCSRF, "update-http"); code != 200 || !bytes.Equal(replay, updated) {
		t.Fatal("keyed update retry changed the original receipt", code)
	}
	if code, _ := invoke(map[string]any{"userID": target.user, "expectedVersion": version, "fields": field("admin_tag", "gold")}, actorCookies, actorCSRF, "update-http"); code != 409 {
		t.Fatal("changed body under the same key did not conflict", code)
	}
	if code, _ := invoke(map[string]any{"userID": target.user, "expectedVersion": version, "fields": field("admin_tag", "gold")}, actorCookies, actorCSRF, "update-stale"); code != 409 {
		t.Fatal("stale expected version did not conflict", code)
	}
	if v, tag := row(); v != version+1 || tag != "vip" {
		t.Fatal("rejected updates changed the user", v, tag)
	}
}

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

func proveReferenceUserUpdateAdminHTTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referenceUserStatusAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string) {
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
	var host string
	invoke := func(body any, cookies []*http.Cookie, csrf, key string) (int, []byte) {
		t.Helper()
		wire, _ := json.Marshal(body)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/user/update-admin", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			request.Host = host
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
	// Decode the stored attribute document (CBOR [1, [[name, {kind, value}]]])
	// instead of matching bytes, so a value under another field cannot pass.
	row := func() (uint64, string, string) {
		t.Helper()
		var version uint64
		var document []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT u.version::bigint,a.document FROM identity.users u JOIN identity.user_attributes a ON a.tenant_id=u.tenant_id AND a.user_id=u.user_id WHERE u.tenant_id=$1 AND u.user_id=$2`, otpTenant, string(target.user)).Scan(&version, &document); err != nil {
			t.Fatal("target user row", err)
		}
		tags, ok := decodeReferenceStringAttributes(document)
		if !ok {
			t.Fatal("stored attribute document is not the native string grammar")
		}
		return version, tags["admin_tag"], tags["self_tag"]
	}
	version, before, self := row()
	// Schema defaults apply on read; registration stores neither tag.
	if before != "" || self != "" {
		t.Fatal("registration stored an administrative tag", before, self)
	}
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
	mixed := append(field("admin_tag", "vip"), field("self_tag", "vip")...)
	if code, _ := invoke(map[string]any{"userID": target.user, "expectedVersion": version, "fields": mixed}, actorCookies, actorCSRF, "update-mixed"); code != 403 {
		t.Fatal("mixed administrator and self-only batch was not denied whole", code)
	}
	oversized := make([]map[string]any, 0, 65)
	for range 65 {
		oversized = append(oversized, field("admin_tag", "vip")[0])
	}
	if code, _ := invoke(map[string]any{"userID": target.user, "expectedVersion": version, "fields": oversized}, actorCookies, actorCSRF, "update-65"); code != 400 {
		t.Fatal("65-field update was not refused", code)
	}
	for name, mismatch := range map[string]map[string]any{
		"wire value":  {"name": "admin_tag", "kind": "string", "value": 5},
		"schema kind": {"name": "admin_tag", "kind": "bool", "value": true},
	} {
		if code, _ := invoke(map[string]any{"userID": target.user, "expectedVersion": version, "fields": []map[string]any{mismatch}}, actorCookies, actorCSRF, "update-mismatch-"+name); code != 400 {
			t.Fatal("kind/value mismatch was not refused", name, code)
		}
	}
	// The single-tenant fixture resolves only its own host; the same
	// administrator presented under another tenant's host is misdirected.
	host = "foreign.example.invalid"
	if code, _ := invoke(body, actorCookies, actorCSRF, "update-foreign-host"); code != 421 {
		t.Fatal("foreign-tenant host admitted the update", code)
	}
	host = ""
	if v, tag, self := row(); v != version || tag != before || self != "" {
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
	if v, tag, self := row(); v != version+1 || tag != "vip" || self != "" {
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
	if v, tag, _ := row(); v != version+1 || tag != "vip" {
		t.Fatal("rejected updates changed the user", v, tag)
	}
	// A later update moves the user on; the original key still replays its
	// committed receipt rather than re-evaluating the stale expected version.
	if code, _ := invoke(map[string]any{"userID": target.user, "expectedVersion": version + 1, "fields": field("admin_tag", "gold")}, actorCookies, actorCSRF, "update-later"); code != 200 {
		t.Fatal("later update failed", code)
	}
	if code, replay := invoke(body, actorCookies, actorCSRF, "update-http"); code != 200 || !bytes.Equal(replay, updated) {
		t.Fatal("original key did not replay its receipt after a later update", code, string(replay))
	}
	if v, tag, _ := row(); v != version+2 || tag != "gold" {
		t.Fatal("replay after a later update changed the user", v, tag)
	}
}

// decodeReferenceStringAttributes reads the native attribute document grammar
// for string-only schemas: [1, [[name, {"kind": "string", "value": text}]]].
// Any other item, kind, trailing byte or duplicate name fails.
func decodeReferenceStringAttributes(data []byte) (map[string]string, bool) {
	head := func(major byte) (uint64, bool) {
		if len(data) == 0 || data[0]>>5 != major {
			return 0, false
		}
		info := data[0] & 0x1f
		data = data[1:]
		switch {
		case info < 24:
			return uint64(info), true
		case info == 24 && len(data) >= 1:
			n := uint64(data[0])
			data = data[1:]
			return n, true
		case info == 25 && len(data) >= 2:
			n := uint64(data[0])<<8 | uint64(data[1])
			data = data[2:]
			return n, true
		}
		return 0, false
	}
	text := func() (string, bool) {
		n, ok := head(3)
		if !ok || uint64(len(data)) < n {
			return "", false
		}
		out := string(data[:n])
		data = data[n:]
		return out, true
	}
	if n, ok := head(4); !ok || n != 2 {
		return nil, false
	}
	if v, ok := head(0); !ok || v != 1 {
		return nil, false
	}
	count, ok := head(4)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, count)
	for range count {
		if n, ok := head(4); !ok || n != 2 {
			return nil, false
		}
		name, ok := text()
		if !ok {
			return nil, false
		}
		if n, ok := head(5); !ok || n != 2 {
			return nil, false
		}
		if key, ok := text(); !ok || key != "kind" {
			return nil, false
		}
		if kind, ok := text(); !ok || kind != "string" {
			return nil, false
		}
		if key, ok := text(); !ok || key != "value" {
			return nil, false
		}
		value, ok := text()
		if _, dup := out[name]; !ok || dup {
			return nil, false
		}
		out[name] = value
	}
	return out, len(data) == 0
}

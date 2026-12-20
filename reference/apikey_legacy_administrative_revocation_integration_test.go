//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresLegacyUSERAdministrativeRevocationHTTPS(t *testing.T) {
	proof := &referenceLegacyAdministratorFixture{policy: &referenceLegacyAdministratorPolicy{}}
	t.Cleanup(func() {
		if !proof.completed {
			t.Error("selected imported USER administrator HTTPS proof did not complete")
		}
	})
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyLegacyAdministrator: proof, postgresBaseline: true})
}

type referenceLegacyAdministratorPolicy struct {
	referenceAPIKeyAdministrativeRevocationPolicy
	denyConfiguration atomic.Bool
}

func (p *referenceLegacyAdministratorPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if p.denyConfiguration.Load() && c.Request.Action == "identity.apikey.delete" && c.Request.Resource.Type == "api-key" && c.Request.Resource.ID == "reference-legacy" {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, ctx.Err()
	}
	return p.referenceAPIKeyAdministrativeRevocationPolicy.Decide(ctx, c)
}

type referenceLegacyAdministratorFixture struct {
	policy    *referenceLegacyAdministratorPolicy
	completed bool
}

func (proof *referenceLegacyAdministratorFixture) prove(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, original reference.FeatureSet, workers reference.WorkerSet, client *http.Client, origin string, target identity.UserID, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	admin := registerReferenceOrganizationHuman(t, ctx, &transport, origin, origin, original, workers, messages, "legacy-key-administrator")
	if admin.user == target {
		t.Fatal("administrator was not an independent actual human")
	}
	proof.policy.mu.Lock()
	proof.policy.actor, proof.policy.target = admin.user, target
	proof.policy.mu.Unlock()
	secretConfig := *c.HTTPAPIKey
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	spec := c.APIKey.Configuration.Spec()
	spec.ID, spec.Algorithm, spec.State, spec.AllowLegacyNoExpiry = "reference-legacy", apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly, true
	legacy, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	selectedKeys := *c.APIKey
	selectedKeys.LegacyConfiguration = legacy
	selectedKeys.LegacyAdministrativeRevocation = true
	selectedKeys.ValidateCanonicalKeyID = func(call context.Context, id apikey.KeyID) error {
		if err := call.Err(); err != nil {
			return err
		}
		if id != "01ARZ3NDEKTSV4RRFFQ69G5FAV" && id != "01ARZ3NDEKTSV4RRFFQ69G5FAT" {
			return apikey.ErrInvalid
		}
		return nil
	}
	c.APIKey = &selectedKeys
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	migration := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/apikey/postgres"})
	migration.CommandID = "migration_legacy_admin_key_0001"
	migration.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("legacy-admin-key-migration"))
	if out, err := stores.ReferenceMigrationApply(ctx, migration); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("selected existing legacy migration", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	targetBearer := referenceAPIKeyBearer(t, ctx, features, c, origin, target)
	adminBearer := referenceAPIKeyBearer(t, ctx, features, c, origin, admin.user, "legacy-key-administrator@example.invalid")
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	status, err := directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: otpTenant, UserID: target})
	if err != nil {
		t.Fatal(err)
	}
	ownership, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: otpTenant, Kind: apikey.OwnerUser, UserID: target, Version: status.AuthorityVersion})
	if err != nil {
		t.Fatal(err)
	}
	id := apikey.KeyID("01ARZ3NDEKTSV4RRFFQ69G5FAV")
	record := apikey.Record{ID: id, Owner: ownership, Version: 3, AuthorityVersion: 2, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Name: "", Status: apikey.KeyActive, Grant: []string{"invoice.read"}, CreatedAt: time.Now().UTC().Add(-500 * 24 * time.Hour).Truncate(time.Microsecond), RootID: id, RootVersion: 2, PreviousID: "01ARZ3NDEKTSV4RRFFQ69G5FAT", Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}
	raw := "reference-bare-legacy-" + string(commandIDForReference(t))
	digest, err := apikey.NewLegacyDigest(sha256.Sum256([]byte(raw)))
	if err != nil {
		t.Fatal(err)
	}
	importKey, _ := identity.NewIdempotencyKey([]byte("legacy-admin-digest-import"))
	if out, err := owner.Import(ctx, apikey.ImportRequest{Authentication: targetBearer, IdempotencyKey: importKey, Record: record, Digest: digest, SourceID: "reference-import-source", SourceVersion: 7, Network: "127.0.0.1"}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine digest-only imported USER", err)
	}
	modernKey, _ := identity.NewIdempotencyKey([]byte("legacy-admin-modern-outside-selection"))
	issued, err := owner.Create(ctx, apikey.CreateRequest{Authentication: targetBearer, IdempotencyKey: modernKey, Name: "modern outside legacy selection", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	modern, ok := issued.Record()
	if !ok {
		t.Fatal("modern key metadata absent")
	}
	read := func(key apikey.KeyID) ([]byte, []byte) {
		t.Helper()
		var wire, storedDigest []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT record,lookup_digest FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id=$2`, otpTenant, string(key)).Scan(&wire, &storedDigest); err != nil {
			t.Fatal(err)
		}
		return wire, storedDigest
	}
	originalWire, originalDigest := read(id)
	modernBefore, _ := read(modern.ID)
	verify := func(allow bool) {
		t.Helper()
		secret, err := apikey.ParseLegacySecret(raw)
		if err != nil {
			t.Fatal(err)
		}
		out, err := owner.VerifyAndConsume(ctx, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: legacy.Spec().ID, ConfigurationRevision: legacy.Spec().Revision, LegacySecret: secret, RequiredPermissions: []string{"invoice.read"}})
		if allow {
			if err != nil || out.Result == nil || out.Result.Record.ID != id {
				t.Fatal("existing bare digest compatibility lost", err)
			}
		} else if err == nil || out.Result != nil {
			t.Fatal("legacy revoked/suspended owner authenticated")
		}
	}
	verify(true)
	newHTTPS := func(selected reference.FeatureSet) *httptest.Server {
		t.Helper()
		server, err := reference.NewServer(serverConfig, deps, selected)
		if err != nil {
			t.Fatal(err)
		}
		api := httptest.NewTLSServer(server.Handler())
		t.Cleanup(api.Close)
		api.Client().Timeout = 5 * time.Second
		return api
	}
	body := map[string]any{"userID": target, "keyID": id, "expectedVersion": record.Version}
	call := func(api *httptest.Server, key string, body map[string]any, auth apikey.Authentication, foreign bool) (int, referenceUpdateReply) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/v1/apikey/delete", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("Authorization", "Bearer "+auth.Bearer.Token())
		if foreign {
			request.Host = "foreign.example.invalid"
		}
		response, err := api.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closed := response.Body.Close()
		var out referenceUpdateReply
		if readErr != nil || closed != nil || len(payload) > 131072 || json.Unmarshal(payload, &out) != nil || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte(`"secret"`)) || bytes.Contains(payload, []byte(`"digest"`)) || bytes.Contains(payload, []byte(raw)) || bytes.Contains(payload, []byte(auth.Bearer.Token())) {
			t.Fatal("imported revoke response leaked credential material or lost custody")
		}
		return response.StatusCode, out
	}
	if code, _ := call(newHTTPS(features), "legacy-admin-unmounted", body, adminBearer, false); code != 404 {
		t.Fatal("unselected legacy administrator route mounted", code)
	}
	h := &reference.HTTPAPIKeyConfiguration{Revoke: true, AdministrativeRevocation: true, SecretNamespace: secretConfig.SecretNamespace, SecretKey: secretConfig.SecretKey}
	c.HTTPAPIKey = h
	_, modernFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := modernFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if code, out := call(newHTTPS(modernFeatures), "modern-admin-no-legacy-fallback", body, adminBearer, false); code != 403 || out.Committed {
		t.Fatal("ordinary modern route silently selected legacy", code)
	}
	h.LegacyAdministrativeRevocation = true
	for _, invalid := range []reference.StoreConfiguration{
		func() reference.StoreConfiguration {
			bad := c
			keys := *c.APIKey
			keys.LegacyAdministrativeRevocation = false
			bad.APIKey = &keys
			return bad
		}(),
		func() reference.StoreConfiguration {
			bad := c
			httpSelection := *h
			httpSelection.AdministrativeRevocation = false
			bad.HTTPAPIKey = &httpSelection
			return bad
		}(),
	} {
		if graph, err := reference.ComposeStores(invalid, deps); err == nil {
			_ = graph.Close(ctx)
			t.Fatal("legacy HTTP profile bypassed explicit native/administrative selection")
		}
	}
	_, selected := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := selected.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	api := newHTTPS(selected)
	if code, out := call(api, "legacy-admin-wrong-human", body, targetBearer, false); code != 403 || out.Committed {
		t.Fatal("ordinary owner impersonated administrator", code)
	}
	if code, out := call(api, "legacy-admin-foreign-tenant", body, adminBearer, true); code != 421 || out.Committed {
		t.Fatal("foreign tenant revoked imported key", code)
	}
	wrongOwner := map[string]any{"userID": admin.user, "keyID": id, "expectedVersion": record.Version}
	if code, out := call(api, "legacy-admin-wrong-owner", wrongOwner, adminBearer, false); code != 403 || out.Committed {
		t.Fatal("administrator target permission widened", code)
	}
	wrongProfile := map[string]any{"userID": target, "keyID": modern.ID, "expectedVersion": modern.Version}
	if code, out := call(api, "legacy-admin-wrong-profile", wrongProfile, adminBearer, false); code != 403 || out.Committed {
		t.Fatal("legacy selected route mutated a modern key", code)
	}
	stale := map[string]any{"userID": target, "keyID": id, "expectedVersion": record.Version + 1}
	if code, out := call(api, "legacy-admin-stale", stale, adminBearer, false); code != 409 || out.Committed {
		t.Fatal("stale imported CAS admitted", code)
	}
	override := map[string]any{"userID": target, "keyID": id, "expectedVersion": record.Version, "configurationID": "reference-automation"}
	if code, out := call(api, "legacy-admin-caller-profile", override, adminBearer, false); code != 400 || out.Committed {
		t.Fatal("caller selected a different algorithm/configuration", code)
	}
	proof.policy.denyConfiguration.Store(true)
	if code, out := call(api, "legacy-admin-no-config-permission", body, adminBearer, false); code != 403 || out.CommandID != "" {
		t.Fatal("exact legacy configuration permission bypassed", code)
	}
	proof.policy.denyConfiguration.Store(false)
	if got, _ := read(id); !bytes.Equal(got, originalWire) {
		t.Fatal("denied legacy operations changed original record")
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target)); err != nil {
		t.Fatal(err)
	}
	verify(false)
	code, out := call(api, "legacy-admin-original", body, adminBearer, false)
	if code != 200 || !out.Committed || out.Key.ID != "" || out.Recovery.UserID != target || out.Recovery.ActorID != identity.ActorID(admin.user) {
		t.Fatal("real administrator could not revoke suspended imported owner", code, out.Error)
	}
	terminalWire, terminalDigest := read(id)
	var beforeFields, afterFields map[string]json.RawMessage
	if json.Unmarshal(originalWire, &beforeFields) != nil || json.Unmarshal(terminalWire, &afterFields) != nil {
		t.Fatal("canonical stored record unavailable")
	}
	for field, value := range map[string]any{"Version": record.Version + 1, "AuthorityVersion": record.AuthorityVersion + 1, "RootVersion": record.RootVersion + 1, "Status": apikey.KeyRevoked, "Grant": []string{}} {
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		beforeFields[field] = wire
	}
	if !reflect.DeepEqual(beforeFields, afterFields) || !bytes.Equal(originalDigest, terminalDigest) {
		t.Fatal("legacy administrative tombstone changed digest, owner, blank name, absent expiry or lineage")
	}
	if code, replay := call(api, "legacy-admin-original", body, adminBearer, false); code != 200 || replay.CommandID != out.CommandID || !replay.Committed {
		t.Fatal("original HTTPS receipt retry failed", code)
	}
	if code, changed := call(api, "legacy-admin-original", stale, adminBearer, false); code != 409 || changed.Committed {
		t.Fatal("same keyed intent accepted changed imported CAS", code)
	}
	if got, _ := read(id); !bytes.Equal(got, terminalWire) {
		t.Fatal("original imported retry repeated a mutation")
	}
	if got, _ := read(modern.ID); !bytes.Equal(got, modernBefore) {
		t.Fatal("legacy route changed unselected modern key")
	}
	proof.policy.mu.Lock()
	proof.policy.deny = true
	proof.policy.mu.Unlock()
	if code, denied := call(api, "legacy-admin-original", body, adminBearer, false); code != 403 || denied.CommandID != "" {
		t.Fatal("withdrawn administrator disclosed original imported receipt", code)
	}
	proof.policy.mu.Lock()
	proof.policy.deny = false
	proof.policy.mu.Unlock()
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET status='active',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target)); err != nil {
		t.Fatal(err)
	}
	verify(false)
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	requestKey, _ := identity.NewIdempotencyKey([]byte("legacy-admin-closed"))
	if result, err := owner.RevokeLegacyForUser(ctx, apikey.AdministrativeRevocation{Authentication: adminBearer, UserID: target, KeyID: id, ExpectedVersion: record.Version, IdempotencyKey: requestKey}); !errors.Is(err, identity.UnavailableError{}) || result.Binding.CommandID != "" {
		t.Fatal("closed Reference handle retained imported revoke authority")
	}
	proof.completed = true
}

//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresAPIKeyCachedQuotaReductionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyQuotaCacheReduction: true, postgresBaseline: true})
}

func proveReferenceAPIKeyCachedQuotaReduction(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, origin string, user identity.UserID) {
	t.Helper()
	secretConfig := *c.HTTPAPIKey
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	_, nativeFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := nativeFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	native, err := nativeFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, nativeFeatures, c, origin, user)
	issued, err := native.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: referenceQuotaCacheKey(t, "quota-cache-create"), Name: "cached quota", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine cache quota key issuance", err)
	}
	record, ok := issued.Record()
	if !ok {
		t.Fatal("genuine key metadata absent")
	}
	raw, err := issued.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(raw)
	if err != nil {
		t.Fatal(err)
	}
	// This real TLS selector supplies only optional positive metadata. The
	// same genuine native source, owner, configuration and quota remain selected.
	observeProjection := selectReferenceAPIKeyValkeyProjection(t, &c, f, user)
	c.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{Update: true, QuotaReduction: true, SecretNamespace: secretConfig.SecretNamespace, SecretKey: secretConfig.SecretKey}
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	selected, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("quota plus real TLS cache initialization", err)
	}
	server, err := reference.NewServer(serverConfig, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewTLSServer(server.Handler())
	t.Cleanup(api.Close)
	api.Client().Timeout = 5 * time.Second
	attempt := func(debit uint64) apikey.AtomicVerificationRequest {
		return apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: debit}
	}
	observe := func() string {
		t.Helper()
		var out string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT capacity_units::text||':'||balance::text||':'||observed_at::text||':'||(SELECT count(*)::text FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$3) FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, otpTenant, record.ConfigurationID, string(record.ID)).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	coldRequest := attempt(1)
	cold, err := selected.VerifyAndConsume(ctx, coldRequest)
	if err != nil || cold.Result == nil || cold.Quota == nil || cold.Quota.Capacity != 5 || cold.Quota.Remaining != 4 {
		t.Fatal("cold real cache/native debit", err)
	}
	originalExpiry, err := observeProjection(ctx, *cold.Result)
	if err != nil || originalExpiry.IsZero() || originalExpiry.After(cold.Result.ValidUntil) || !time.Now().Before(originalExpiry) {
		t.Fatal("original physical positive projection absent or overlong", err)
	}
	assertOldEntry := func() {
		t.Helper()
		expiry, err := observeProjection(ctx, *cold.Result)
		if err != nil || !expiry.Equal(originalExpiry) || !time.Now().Before(expiry) {
			t.Fatal("old positive disappeared or renewed its original authority bound", err)
		}
	}
	warm, err := selected.VerifyAndConsume(ctx, attempt(1))
	if err != nil || warm.Result == nil || warm.Quota == nil || warm.Quota.Remaining != 3 || warm.Result.ValidUntil.After(cold.Result.ValidUntil) {
		t.Fatal("warm old quota attempt skipped native debit or renewed deadline", err)
	}
	assertOldEntry()
	call := func(key string, version, capacity uint64) (int, referenceQuotaUpdateReply) {
		t.Helper()
		wire, err := json.Marshal(map[string]any{"keyID": record.ID, "expectedVersion": version, "name": record.Name, "permissions": slices.Clone(record.Grant), "quotaCapacity": capacity})
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/v1/apikey/update", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		r.Header.Set("Authorization", "Bearer "+caller.Bearer.Token())
		response, err := api.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		var out referenceQuotaUpdateReply
		if readErr != nil || closeErr != nil || len(payload) > 131072 || json.Unmarshal(payload, &out) != nil || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte(raw)) || bytes.Contains(payload, []byte(caller.Bearer.Token())) || bytes.Contains(payload, []byte(`"secret"`)) || bytes.Contains(payload, []byte(`"digest"`)) {
			t.Fatal("quota-cache HTTPS response custody")
		}
		return response.StatusCode, out
	}
	status, reduced := call("quota-cache-original", record.Version, 2)
	if status != 200 || !reduced.Committed || reduced.Quota == nil || reduced.Quota.Capacity != 2 || reduced.Quota.Remaining != 2 || reduced.Key.Version != record.Version+1 || reduced.Key.AuthorityVersion != record.AuthorityVersion+1 || reduced.Key.RootVersion != record.RootVersion+1 {
		t.Fatal("cached composition did not apply native quota reduction", status, reduced.Error)
	}
	assertOldEntry()
	// No invalidation was delivered. The physically warm old address must not
	// authorize its old allowance under either the new key or aggregate epoch.
	denied, err := selected.VerifyAndConsume(ctx, attempt(3))
	if !errors.Is(err, apikey.ErrDenied) || denied.Result != nil || denied.State != apikey.VerificationAttemptNotDebited || denied.Quota == nil || denied.Quota.Capacity != 2 || denied.Quota.Remaining != 2 {
		t.Fatal("old positive restored configured capacity after reduction", err)
	}
	assertOldEntry()
	freshRequest := attempt(1)
	fresh, err := selected.VerifyAndConsume(ctx, freshRequest)
	if err != nil || fresh.Result == nil || fresh.Quota == nil || fresh.Quota.Capacity != 2 || fresh.Quota.Remaining != 1 || fresh.Result.Record.AuthorityVersion != record.AuthorityVersion+1 || fresh.Result.ValidateAt(c.APIKey.Configuration, time.Now()) != nil {
		t.Fatal("new cache epoch lost current native policy/freshness", err)
	}
	beforeReplay := observe()
	replayed, err := selected.VerifyAndConsume(ctx, freshRequest)
	if err != nil || replayed.Quota == nil || *replayed.Quota != *fresh.Quota || replayed.Result == nil || replayed.Result.ValidUntil.After(fresh.Result.ValidUntil) || observe() != beforeReplay {
		t.Fatal("cached matching attempt refilled, debited or renewed authority", err)
	}
	original, err := selected.Update(ctx, apikey.UpdateRequest{Authentication: caller, IdempotencyKey: referenceQuotaCacheKey(t, "quota-cache-original"), KeyID: record.ID, ExpectedVersion: record.Version, Name: record.Name, Permissions: record.Grant, QuotaCapacity: new(uint64(2)), Network: "127.0.0.1"})
	if err != nil || original.Quota == nil || *original.Quota != *reduced.Quota || original.Receipt.Binding.CommandID != reduced.CommandID || observe() != beforeReplay {
		t.Fatal("direct cached-graph update lost original native snapshot", err)
	}
	if status, out := call("quota-cache-stale-order", record.Version, 1); status != 409 || out.Committed || observe() != beforeReplay {
		t.Fatal("stale quota order changed native policy", status)
	}
	if status, out := call("quota-cache-expansion", record.Version+1, 3); status != 403 || out.Committed || observe() != beforeReplay {
		t.Fatal("cache selection expanded native quota", status)
	}
	assertOldEntry()
	last, err := selected.VerifyAndConsume(ctx, attempt(1))
	if err != nil || last.Result == nil || last.Quota == nil || last.Quota.Capacity != 2 || last.Quota.Remaining != 0 || last.Result.ValidUntil.After(fresh.Result.ValidUntil) {
		t.Fatal("warm reduced epoch restored allowance or extended cached deadline", err)
	}
	denied, err = selected.VerifyAndConsume(ctx, attempt(1))
	if !errors.Is(err, apikey.ErrDenied) || denied.Result != nil || denied.State != apikey.VerificationAttemptNotDebited || denied.Quota == nil || denied.Quota.Capacity != 2 || denied.Quota.Remaining != 0 {
		t.Fatal("warm cache authorized exhausted reduced quota", err)
	}
	assertOldEntry()
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	blockedRequest := attempt(1)
	blocked, cacheErr := selected.VerifyAndConsume(ctx, blockedRequest)
	if cacheErr == nil || blocked.Result != nil || blocked.Validate() != nil {
		t.Fatal("warm old authority overrode current owner denial/ambiguity", cacheErr)
	}
	beforeNative := observe()
	plain, plainErr := native.VerifyAndConsume(ctx, blockedRequest)
	var nativeUnknown, cacheUnknown apikey.ErrDebitOutcomeUnknown
	sameDenial := errors.Is(plainErr, apikey.ErrDenied) && errors.Is(cacheErr, apikey.ErrDenied)
	sameAmbiguity := errors.As(plainErr, &nativeUnknown) && errors.As(cacheErr, &cacheUnknown) && nativeUnknown.AttemptID == cacheUnknown.AttemptID && cacheUnknown.AttemptID == blockedRequest.AttemptID
	if (!sameDenial && !sameAmbiguity) || !reflect.DeepEqual(plain, blocked) || observe() != beforeNative {
		t.Fatal("cache owner denial differs from exact native source retry", plainErr)
	}
	assertOldEntry()
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := selected.VerifyAndConsume(ctx, attempt(1)); !errors.Is(err, identity.UnavailableError{}) || out.Result != nil || observe() != beforeNative {
		t.Fatal("closed cached graph retained source/cache authority", err)
	}
}

func referenceQuotaCacheKey(t *testing.T, value string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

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

func TestReferencePostgresAPIKeyQuotaReductionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyQuotaReduction: true, postgresBaseline: true})
}

func configureReferenceAPIKeyQuotaReduction(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	n := *c.APIKey
	spec := n.Configuration.Spec()
	spec.Quota, spec.TokenBucket = apikey.QuotaTokenBucket, apikey.TokenBucketPolicy{Capacity: 5, RefillAmount: 1, RefillInterval: time.Hour}
	var err error
	n.Configuration, err = apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	n.QuotaReduction = true
	c.APIKey = &n
}

type referenceQuotaUpdateReply struct {
	referenceUpdateReply
	Quota *apikey.QuotaMetadata `json:"quota"`
}

func proveReferenceAPIKeyQuotaReduction(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, origin string, user identity.UserID) {
	t.Helper()
	secretConfig := *c.HTTPAPIKey
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	_, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	key, _ := identity.NewIdempotencyKey([]byte("reference-quota-target"))
	issued, err := owner.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key, Name: "quota target", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine Reference quota key issuance", err)
	}
	record, ok := issued.Record()
	if !ok {
		t.Fatal("quota key metadata absent")
	}
	raw, err := issued.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(raw)
	if err != nil {
		t.Fatal(err)
	}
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
	body := map[string]any{"keyID": record.ID, "expectedVersion": record.Version, "name": record.Name, "permissions": slices.Clone(record.Grant), "quotaCapacity": uint64(2)}
	call := func(api *httptest.Server, requestKey string, body map[string]any, foreign bool) (int, referenceQuotaUpdateReply) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/v1/apikey/update", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", requestKey)
		r.Header.Set("Authorization", "Bearer "+caller.Bearer.Token())
		if foreign {
			r.Host = "foreign.example.invalid"
		}
		response, err := api.Client().Do(r)
		if err != nil {
			t.Fatal("actual quota HTTPS", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		var out referenceQuotaUpdateReply
		if readErr != nil || closeErr != nil || len(payload) > 131072 || json.Unmarshal(payload, &out) != nil || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte(raw)) || bytes.Contains(payload, []byte(caller.Bearer.Token())) || bytes.Contains(payload, []byte(`"secret"`)) || bytes.Contains(payload, []byte(`"digest"`)) {
			t.Fatal("quota response disclosed credential custody")
		}
		return response.StatusCode, out
	}
	if status, _ := call(newHTTPS(features), "quota-unselected", body, false); status != 404 {
		t.Fatal("unselected quota mutation exposed", status)
	}
	c.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{Update: true, QuotaReduction: true, SecretNamespace: secretConfig.SecretNamespace, SecretKey: secretConfig.SecretKey}
	for _, bad := range []reference.HTTPAPIKeyConfiguration{{Update: true, QuotaReduction: true, OrganizationOwned: true}, {Update: true, QuotaReduction: true, Create: true}, {QuotaReduction: true}} {
		bad.SecretNamespace, bad.SecretKey = secretConfig.SecretNamespace, secretConfig.SecretKey
		invalid := c
		invalid.HTTPAPIKey = &bad
		if graph, err := reference.ComposeStores(invalid, deps); err == nil {
			_ = graph.Close(ctx)
			t.Fatal("quota selection expanded another management profile")
		}
	}
	withoutNativeSelection := c
	nativeSelection := *c.APIKey
	nativeSelection.QuotaReduction = false
	withoutNativeSelection.APIKey = &nativeSelection
	if graph, err := reference.ComposeStores(withoutNativeSelection, deps); err == nil {
		_ = graph.Close(ctx)
		t.Fatal("HTTP quota selection lacked explicit native owner selection")
	}
	// Organization cache composition stays outside this USER profile. Modern
	// USER cache selection must still validate its own exact transport contract.
	for _, organization := range []bool{false, true} {
		invalid := c
		n := *c.APIKey
		if organization {
			n.OrganizationValkey = &reference.APIKeyOrganizationValkeyConfiguration{}
		} else {
			n.Valkey = &reference.APIKeyValkeyConfiguration{}
		}
		invalid.APIKey = &n
		graph, err := reference.ComposeStores(invalid, deps)
		if err == nil {
			_ = graph.Close(ctx)
			t.Fatal("quota selection accepted an unsupported organization or malformed USER cache")
		}
		failure, ok := errors.AsType[identity.InvalidInputError](err)
		field := "reference_api_key_valkey"
		if organization {
			field = "reference_api_key"
		}
		if !ok || failure.Field != field {
			t.Fatal("quota opt-in did not preserve the selected native/cache configuration boundary")
		}
	}
	_, selected := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := selected.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	api := newHTTPS(selected)
	if status, out := call(api, "quota-wrong-tenant", body, true); status != 421 || out.Committed {
		t.Fatal("foreign tenant changed quota", status)
	}
	stale := map[string]any{"keyID": record.ID, "expectedVersion": record.Version + 1, "name": record.Name, "permissions": record.Grant, "quotaCapacity": uint64(2)}
	if status, out := call(api, "quota-stale", stale, false); status != 409 || out.Committed {
		t.Fatal("stale quota CAS reached mutation", status)
	}
	status, reduced := call(api, "quota-original", body, false)
	if status != 200 || !reduced.Committed || reduced.Quota == nil || reduced.Quota.Capacity != 2 || reduced.Quota.Remaining != 2 || reduced.Key.Version != record.Version+1 || reduced.Key.AuthorityVersion != record.AuthorityVersion+1 || reduced.Key.RootVersion != record.RootVersion+1 {
		t.Fatal("real quota HTTPS did not clamp native owner", status, reduced.Error)
	}
	if status, again := call(api, "quota-original", body, false); status != 200 || again.CommandID != reduced.CommandID || again.Quota == nil || *again.Quota != *reduced.Quota {
		t.Fatal("quota HTTPS retry renewed original allowance", status)
	}
	current, err := selected.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	verification := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(id), TenantID: caller.TenantID, ConfigurationID: c.APIKey.Configuration.Spec().ID, ConfigurationRevision: c.APIKey.Configuration.Spec().Revision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 3}
	if out, err := current.VerifyAndConsume(ctx, verification); !errors.Is(err, apikey.ErrDenied) || out.Result != nil || out.Quota == nil || out.Quota.Capacity != 2 {
		t.Fatal("HTTPS capacity was metadata-only instead of native debit authority", err)
	}
	id, _ = identity.NewCommandID()
	verification.AttemptID = apikey.VerificationAttemptID(id)
	verification.DebitAmount = 2
	if out, err := current.VerifyAndConsume(ctx, verification); err != nil || out.Quota == nil || out.Quota.Capacity != 2 || out.Quota.Remaining != 0 {
		t.Fatal("reduced Reference native debit", err)
	}
	if status, again := call(api, "quota-original", body, false); status != 200 || again.Quota == nil || *again.Quota != *reduced.Quota {
		t.Fatal("debit changed original management snapshot", status)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if status, out := call(api, "quota-original", body, false); status != 403 || out.CommandID != "" {
		t.Fatal("suspended owner recovered quota mutation authority", status)
	}
}

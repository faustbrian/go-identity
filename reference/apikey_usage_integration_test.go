//go:build integration

package reference_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresAPIKeyUsageWithWarmValkey(t *testing.T) {
	if os.Getenv("APIKEY_VALKEY_ENDPOINT") == "" {
		t.Skip("requires an explicit local TLS Valkey fixture")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyUsage: true, postgresBaseline: true})
}

func proveReferenceAPIKeyUsage(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, origin string, user identity.UserID) {
	t.Helper()
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	_, ordinaryFeatures := composeReferenceAPIKeyGraph(t, c, deps, workers)
	if err := ordinaryFeatures.Initialize(ctx); err != nil {
		t.Fatal("original usage-unselected graph readiness", err)
	}
	ordinary, err := ordinaryFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, ordinaryFeatures, c, origin, user)
	idempotency, err := identity.NewIdempotencyKey([]byte("reference-usage-original-key"))
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ordinary.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: idempotency, Name: "bounded usage", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine Reference usage key issuance", err)
	}
	record, ok := issued.Record()
	if !ok || record.Owner.Spec().Kind != apikey.OwnerUser || record.Owner.Spec().UserID != user {
		t.Fatal("usage witness lacks genuine self-owned key")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original usage key custody", err)
	}
	secret, err := apikey.ParseSecret(wire)
	wire = ""
	if err != nil {
		t.Fatal(err)
	}
	attempt := func() apikey.AtomicVerificationRequest {
		return apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}}
	}
	if out, err := ordinary.VerifyAndConsume(ctx, attempt()); err != nil || out.Result == nil {
		t.Fatal("default Reference verification acquired a usage prerequisite", err)
	}
	var installed *string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity_api_keys.usage')::text`).Scan(&installed); err != nil || installed != nil {
		t.Fatal("default Reference catalog installed selected usage history", err)
	}
	if out, err := ordinary.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: record.ID}); err != nil || !out.Record.LastUsedAt.IsZero() {
		t.Fatal("default Reference management projected usage", err)
	}

	selectedConfig := c
	keys := *c.APIKey
	observer, err := apikey.NewUsageObserver(time.Microsecond)
	if err != nil {
		t.Fatal(err)
	}
	keys.Usage, keys.MetadataPaging = &observer, true
	selectedConfig.APIKey = &keys
	observeCache := selectReferenceAPIKeyValkeyProjection(t, &selectedConfig, f, user)
	stores, features := composeReferenceAPIKeyGraph(t, selectedConfig, deps, workers)
	observer, _ = apikey.NewUsageObserver(time.Hour)
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/apikey/postgres"})
	request.CommandID = "migration_apikey_usage_consumer_0001"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("apply-api-key-usage-consumer"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := stores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("selected actual Reference usage/paging migrations", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("selected usage and TLS projection graph readiness", err)
	}
	selected, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	readUsage := func() (time.Time, string) {
		t.Helper()
		out, err := selected.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: record.ID})
		if err != nil || out.Record.LastUsedAt.IsZero() {
			t.Fatal("selected Reference owner did not expose native last-used", err)
		}
		var at time.Time
		var interval int64
		var generation string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT last_used_at,minimum_interval_us,xmin::text FROM identity_api_keys.usage WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, otpTenant, record.ConfigurationID, string(record.ID)).Scan(&at, &interval, &generation); err != nil || interval != 1 || !at.Equal(out.Record.LastUsedAt) {
			t.Fatal("Reference usage lost exact native timestamp/copied sampling policy", err)
		}
		if out.Record.Version != record.Version || out.Record.AuthorityVersion != record.AuthorityVersion || out.Record.ExpiresAt != record.ExpiresAt {
			t.Fatal("usage projection changed credential identity or expiry")
		}
		return at, generation
	}
	cold, err := selected.VerifyAndConsume(ctx, attempt())
	if err != nil || cold.Result == nil {
		t.Fatal("selected cold native usage verification", err)
	}
	firstAt, firstGeneration := readUsage()
	if !firstAt.Equal(cold.Result.VerifiedAt) {
		t.Fatal("Reference last-used replaced original native verification time")
	}
	expiry, err := observeCache(ctx, *cold.Result)
	if err != nil || expiry.IsZero() || !expiry.After(time.Now()) {
		t.Fatal("usage witness lacks actual warm TLS positive entry", err)
	}
	warmRequest := attempt()
	warm, err := selected.VerifyAndConsume(ctx, warmRequest)
	if err != nil || warm.Result == nil {
		t.Fatal("selected warm native usage verification", err)
	}
	warmAt, warmGeneration := readUsage()
	if !warmAt.After(firstAt) || !warmAt.Equal(warm.Result.VerifiedAt) || warmGeneration == firstGeneration {
		t.Fatal("warm positive metadata bypassed authoritative usage observation")
	}
	if current, err := observeCache(ctx, *warm.Result); err != nil || !current.Equal(expiry) {
		t.Fatal("usage observation renewed original cached metadata expiry", err)
	}
	replay, replayErr := selected.VerifyAndConsume(ctx, warmRequest)
	if replayErr != nil && !errors.Is(replayErr, apikey.ErrDenied) || replay.Outcome != warm.Outcome || replay.Original != warm.Original {
		t.Fatal("usage replay replaced original native outcome", replayErr)
	}
	if at, generation := readUsage(); !at.Equal(warmAt) || generation != warmGeneration {
		t.Fatal("original warm attempt replay wrote usage again")
	}
	denied := attempt()
	denied.RequiredPermissions = []string{"invoice.write"}
	if out, err := selected.VerifyAndConsume(ctx, denied); !errors.Is(err, apikey.ErrDenied) || out.Result != nil {
		t.Fatal("denied Reference permission use acquired a principal", err)
	}
	if at, generation := readUsage(); !at.Equal(warmAt) || generation != warmGeneration {
		t.Fatal("denied warm use refreshed usage")
	}
	page, err := selected.List(ctx, apikey.ListRequest{Authentication: caller, Limit: 200})
	if err != nil || len(page.Records) != 1 || page.Records[0].ID != record.ID || !page.Records[0].LastUsedAt.Equal(warmAt) {
		t.Fatal("current Reference owner page lost last-used", err)
	}
	foreign := caller
	foreign.TenantID = "foreign-tenant"
	if out, err := selected.Get(ctx, apikey.GetRequest{Authentication: foreign, KeyID: record.ID}); err == nil || out.Record.ID != "" {
		t.Fatal("Reference last-used escaped tenant admission")
	}
	if out, err := ordinary.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: record.ID}); err != nil || !out.Record.LastUsedAt.IsZero() {
		t.Fatal("selected observation broadened the original management profile", err)
	}
}

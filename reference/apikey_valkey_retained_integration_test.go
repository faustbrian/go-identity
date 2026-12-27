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
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestReferencePostgresAPIKeyValkeyRetainedRevision selects the USER Valkey
// projection with a retained revision adopted over an existing key. The
// retained key verifies through the selected graph by native pass-through and
// adds no cache entry, while a key issued at the current revision is cached
// as before.
func TestReferencePostgresAPIKeyValkeyRetainedRevision(t *testing.T) {
	if os.Getenv("APIKEY_VALKEY_ENDPOINT") == "" {
		t.Skip("requires an explicit local TLS Valkey fixture")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyValkeyRetained: true, postgresBaseline: true})
}

func proveReferenceAPIKeyValkeyRetained(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, origin string, user identity.UserID) {
	t.Helper()
	configureReferenceAPIKey(t, &c, origin)
	configureReferenceAPIKeyValkeyQuota(t, &c)
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	nativeStores, nativeFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	request := applyRequest(t, ctx, nativeStores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "identity/apikey/postgres"})
	request.CommandID = "migration_apikey_valkey_retained_0001"
	request.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("apply-api-key-valkey-retained"))
	if out, err := nativeStores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("Reference native API-key migration", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	if backend, err = backend.ForNamespace("identity_api_key_quotas"); err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(apikeypg.QuotaMigrationSource{Version: 7101}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("native quota prerequisite", err)
	}
	if err := nativeFeatures.Initialize(ctx); err != nil {
		t.Fatal("native Reference graph initialization", err)
	}
	native, err := nativeFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, nativeFeatures, c, origin, user)
	issue := func(keys *reference.APIKeyService, slug string) (apikey.Record, apikey.Secret) {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte("reference-valkey-retained-" + slug))
		if err != nil {
			t.Fatal(err)
		}
		issued, err := keys.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key, Name: "Reference retained projection", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
		if err != nil {
			t.Fatal("Reference key issuance", slug, err)
		}
		record, ok := issued.Record()
		raw, revealErr := issued.Reveal()
		secret, parseErr := apikey.ParseSecret(raw)
		if !ok || revealErr != nil || parseErr != nil {
			t.Fatal("issued key not delivered", slug)
		}
		return record, secret
	}
	attempt := func(record apikey.Record, secret apikey.Secret) apikey.AtomicVerificationRequest {
		return apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
	}
	retainedKey, retainedSecret := issue(native, "old")

	selected := c
	_ = selectReferenceAPIKeyValkeyProjection(t, &selected, f, user)
	selected = referenceRetainedSelection(t, selected, time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond))
	organization := selected
	organizationKeys := *selected.APIKey
	organizationKeys.Valkey, organizationKeys.OrganizationValkey = nil, &reference.APIKeyOrganizationValkeyConfiguration{}
	organization.APIKey = &organizationKeys
	if graph, err := reference.ComposeStores(organization, deps); err == nil {
		_ = graph.Close(ctx)
		t.Fatal("organization Valkey composed with a retained revision")
	} else if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_api_key" {
		t.Fatal("organization Valkey with a retained revision refused for the wrong reason", err)
	}
	selectedStores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workerConfigs)
	adoptReferenceRetained(t, ctx, f, selectedStores, selectedFeatures, selected, "valkey")
	keys, err := selectedFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	retained := selected.APIKey.RetainedRevision.Configuration.Spec()
	if retainedKey.ConfigurationRevision != retained.Revision {
		t.Fatal("the existing key is not at the retained revision")
	}
	before := referenceOwnedValkeyKeys(t, ctx)
	for range 2 {
		out, err := keys.VerifyAndConsume(ctx, attempt(retainedKey, retainedSecret))
		if err != nil || out.Result == nil || out.Result.Record.ID != retainedKey.ID || out.Result.Record.ConfigurationRevision != retained.Revision || out.State != apikey.VerificationAttemptDebited {
			t.Fatal("a retained key did not verify through the selected Valkey graph", err)
		}
	}
	if added := referenceValkeyAdded(before, referenceOwnedValkeyKeys(t, ctx)); len(added) != 0 {
		t.Fatal("a retained-revision verification was cached", len(added))
	}
	currentKey, currentSecret := issue(keys, "current")
	if currentKey.ConfigurationRevision != selected.APIKey.Configuration.Spec().Revision {
		t.Fatal("the new key is not at the current revision")
	}
	if out, err := keys.VerifyAndConsume(ctx, attempt(currentKey, currentSecret)); err != nil || out.Result == nil {
		t.Fatal("a current-revision key did not verify through the selected Valkey graph", err)
	}
	if added := referenceValkeyAdded(before, referenceOwnedValkeyKeys(t, ctx)); len(added) != 1 {
		t.Fatal("the current-revision verification was not cached exactly once", len(added))
	}
}

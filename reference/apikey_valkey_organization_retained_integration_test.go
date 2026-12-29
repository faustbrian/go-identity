//go:build integration

package reference_test

import (
	"context"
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
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestReferencePostgresOrganizationAPIKeyValkeyRetainedRevision selects the
// organization Valkey projection with a retained revision adopted over an
// existing organization key. The retained key verifies through the selected
// graph by native pass-through and adds no cache entry, while an organization
// key issued at the current revision is cached as before.
func TestReferencePostgresOrganizationAPIKeyValkeyRetainedRevision(t *testing.T) {
	if os.Getenv("APIKEY_VALKEY_ENDPOINT") == "" {
		t.Skip("requires an explicit local TLS Valkey fixture")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organizationKey: true, organizationAPIKeyValkeyRetained: true, postgresBaseline: true})
}

func proveReferenceOrganizationAPIKeyValkeyRetained(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, origin string, user identity.UserID) {
	t.Helper()
	if !c.APIKey.OrganizationOwned || c.APIKey.Valkey != nil || c.APIKey.OrganizationValkey != nil || c.APIKey.LegacyConfiguration != (apikey.Configuration{}) {
		t.Fatal("explicit native modern organization profile required")
	}
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	nativeStores, nativeFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	request := applyRequest(t, ctx, nativeStores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "organization/postgres", "identity/apikey/postgres"})
	request.CommandID = "migration_org_apikey_valkey_retained_0001"
	request.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("apply-organization-api-key-valkey-retained"))
	if out, err := nativeStores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("Reference native organization API-key migration", err)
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
		t.Fatal("native organization quota prerequisite", err)
	}
	if err := nativeFeatures.Initialize(ctx); err != nil {
		t.Fatal("native organization graph initialization", err)
	}
	native, err := nativeFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	orgs, err := nativeFeatures.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	creator := referenceAPIKeyBearer(t, ctx, nativeFeatures, c, origin, user)
	key := func(text string) identity.IdempotencyKey {
		t.Helper()
		value, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	created, err := orgs.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: creator.TenantID, Bearer: creator.Bearer}, IdempotencyKey: key("reference-org-retained-create"), Name: "Reference retained owner", Slug: "reference-org-retained", CorrelationID: "reference-org-retained-create"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine Reference organization creation", err)
	}
	orgID := apikey.OrganizationID(created.OrganizationID)
	issue := func(keys *reference.APIKeyService, slug string) (apikey.Record, apikey.Secret) {
		t.Helper()
		issued, err := keys.CreateOrganization(ctx, apikey.OrganizationCreateRequest{CreateRequest: apikey.CreateRequest{Authentication: creator, IdempotencyKey: key("reference-org-valkey-retained-" + slug), Name: "Reference organization retained projection", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"}, OrganizationID: orgID})
		if err != nil {
			t.Fatal("Reference organization key issuance", slug, err)
		}
		record, ok := issued.Record()
		raw, revealErr := issued.Reveal()
		secret, parseErr := apikey.ParseSecret(raw)
		if !ok || revealErr != nil || parseErr != nil || record.Owner.Spec().Kind != apikey.OwnerOrganization || record.Owner.Spec().OrganizationID != orgID {
			t.Fatal("issued organization key not delivered", slug)
		}
		return record, secret
	}
	attempt := func(record apikey.Record, secret apikey.Secret) apikey.AtomicVerificationRequest {
		return apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
	}
	retainedKey, retainedSecret := issue(native, "old")

	selected := c
	_ = selectReferenceOrganizationAPIKeyValkeyProjection(t, &selected, f, orgID)
	selected = referenceRetainedSelection(t, selected, time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond))
	selectedStores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workerConfigs)
	adoptReferenceRetained(t, ctx, f, selectedStores, selectedFeatures, selected, "org_valkey")
	keys, err := selectedFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	retained := selected.APIKey.RetainedRevision.Configuration.Spec()
	if retainedKey.ConfigurationRevision != retained.Revision {
		t.Fatal("the existing organization key is not at the retained revision")
	}
	before := referenceOwnedValkeyKeys(t, ctx)
	for range 2 {
		out, err := keys.VerifyAndConsume(ctx, attempt(retainedKey, retainedSecret))
		if err != nil || out.Result == nil || out.Result.Record.ID != retainedKey.ID || out.Result.Record.ConfigurationRevision != retained.Revision || out.Result.Owner != retainedKey.Owner || out.Result.Owner.Spec().UserID != "" || out.State != apikey.VerificationAttemptDebited {
			t.Fatal("a retained organization key did not verify through the selected organization Valkey graph", err)
		}
	}
	if added := referenceValkeyAdded(before, referenceOwnedValkeyKeys(t, ctx)); len(added) != 0 {
		t.Fatal("a retained-revision organization verification was cached", len(added))
	}
	currentKey, currentSecret := issue(keys, "current")
	if currentKey.ConfigurationRevision != selected.APIKey.Configuration.Spec().Revision {
		t.Fatal("the new organization key is not at the current revision")
	}
	if out, err := keys.VerifyAndConsume(ctx, attempt(currentKey, currentSecret)); err != nil || out.Result == nil || out.Result.Owner != currentKey.Owner {
		t.Fatal("a current-revision organization key did not verify through the selected organization Valkey graph", err)
	}
	if added := referenceValkeyAdded(before, referenceOwnedValkeyKeys(t, ctx)); len(added) != 1 {
		t.Fatal("the current-revision organization verification was not cached exactly once", len(added))
	}
}

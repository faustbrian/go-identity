//go:build integration

package reference_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// referenceRetainedSelection selects the API-key configuration as the
// retained revision of its next revision, until the cutoff, without touching
// storage. Keys issued before it stay at the retained revision.
func referenceRetainedSelection(t *testing.T, c reference.StoreConfiguration, until time.Time) reference.StoreConfiguration {
	t.Helper()
	selection := *c.APIKey
	spec := selection.Configuration.Spec()
	retainedSpec := spec
	retainedSpec.State = apikey.ConfigurationVerifyOnly
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Revision++
	if selection.Configuration, err = apikey.NewConfiguration(spec); err != nil {
		t.Fatal(err)
	}
	selection.RetainedRevision = &apikeypg.RetainedRevisionConfig{Configuration: retained, VerifyUntil: until}
	c.APIKey = &selection
	return c
}

// adoptReferenceRetained applies the retained-revision history on a graph
// composed with referenceRetainedSelection, adopts the tenant through the
// trusted operation and starts the graph, leaving one retained row.
func adoptReferenceRetained(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet, c reference.StoreConfiguration, name string) {
	t.Helper()
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/apikey/postgres"})
	apply.CommandID = identity.CommandID("migration_apikey_retained_" + name)
	apply.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("api-key-retained-history-" + name))
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("selected retained-revision migration", err)
	}
	id := c.APIKey.Configuration.Spec().ID
	var epoch string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, otpTenant, id).Scan(&epoch); err != nil {
		t.Fatal(err)
	}
	expected, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.AdoptAPIKeyConfigurationRevision(ctx, otpTenant, expected); err != nil {
		t.Fatal("trusted retained-revision adoption", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("retained-revision graph startup", err)
	}
	var children int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2 AND enabled`, otpTenant, id).Scan(&children); err != nil || children != 1 {
		t.Fatal("the tenant holds no enabled retained row", children, err)
	}
}

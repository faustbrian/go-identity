//go:build integration

package reference_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresOAuthOrganizationAPIKeyExchangePopulatedUpgrade(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		apiKey: true, apiKeyUpgrade: true, oauthUserAPIKeyExchange: true, postgresBaseline: true,
		oauthOrganizationAPIKeyExchangeUpgrade: true,
	})
}

// The existing USER HTTPS proof has already issued a genuine source key and
// exchanged, introspected and revoked real descendants. This fixture proves
// migration and disabled-history retention only; active organization issuance
// remains the separate fresh organization HTTPS proof.
func proveReferencePopulatedOrganizationExchangeUpgrade(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, config reference.ReferenceConfig) {
	t.Helper()
	if c.OAuthUserAPIKeyExchange == nil || c.OAuthUserAPIKeyExchange.Schema != "oauth_store" ||
		c.OAuthOrganizationAPIKeyExchange != nil || c.RetainOAuthOrganizationAPIKeyExchangeHistorySchema != "" {
		t.Fatal("populated upgrade requires the actual selected USER graph and its original schema")
	}
	pool := deps.PostgreSQL
	var grants, artifacts int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM oauth_store.grants WHERE api_key_only AND user_id IS NOT NULL
  AND api_key_source#>>'{Owner,Kind}'='1' AND api_key_source#>>'{Owner,UserID}'=user_id::text),
 (SELECT count(*) FROM oauth_store.artifacts WHERE api_key_only)`).Scan(&grants, &artifacts); err != nil || grants == 0 || artifacts == 0 {
		t.Fatal("USER HTTPS proof did not leave actual USER grants and access artifacts", err)
	}
	ledgerVersions := func() string {
		t.Helper()
		var versions string
		if err := pool.Raw().QueryRow(ctx, `SELECT array_agg(version ORDER BY version)::text
 FROM public.golib_migrations_identity_oauth_user_api_key`).Scan(&versions); err != nil {
			t.Fatal("read original native exchange ledger", err)
		}
		return versions
	}
	if ledgerVersions() != "{1,2,3,4,5,6,7,8}" {
		t.Fatal("populated predecessor did not retain exactly native USER versions 1 through 8")
	}
	// Snapshot every persisted OAuth row, not just a count or the revoked source.
	// Custodied payloads remain local comparison inputs and never enter output.
	snapshot := func() [5]string {
		t.Helper()
		var rows [5]string
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT coalesce(jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text)::text,'[]') FROM oauth_store.grants g),
 (SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text)::text,'[]') FROM oauth_store.artifacts a),
 (SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text)::text,'[]') FROM oauth_store.effects e),
 (SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text)::text,'[]') FROM oauth_store.consents c),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY version)::text
  FROM public.golib_migrations_identity_oauth_user_api_key m WHERE version<=8)`).Scan(&rows[0], &rows[1], &rows[2], &rows[3], &rows[4]); err != nil {
			t.Fatal("snapshot populated USER rows and original native prefix", err)
		}
		return rows
	}
	before := snapshot()
	c.RetainOAuthOrganizationAPIKeyExchangeHistorySchema = c.OAuthUserAPIKeyExchange.Schema
	c.OAuthUserAPIKeyExchange, c.HTTPOAuthUserAPIKeyExchange = nil, nil
	c.RetainOAuthUserAPIKeyExchangeHistorySchema = ""
	stores, _ := composeReferenceAPIKeyGraph(t, c, deps, workers)
	checked, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"oauth-server/postgres"}})
	if err != nil || len(checked.Statuses) != 1 || checked.Statuses[0].CurrentVersion != 8 || checked.Statuses[0].RequiredVersion != 12 || checked.Statuses[0].Compatibility == reference.MigrationCompatible {
		t.Fatal("organization history did not require its native suffix on the populated USER ledger", err)
	}
	source, err := stores.OAuthOrganizationAPIKeyExchangeMigrationSource()
	if err != nil {
		t.Fatal("select the actual complete organization native history", err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.OAuthUserAPIKeyExchangeMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("append actual organization versions 9 through 12 to the populated USER ledger", err)
	}
	if ledgerVersions() != "{1,2,3,4,5,6,7,8,9,10,11,12}" || snapshot() != before {
		t.Fatal("organization upgrade replaced USER history or changed existing OAuth rows")
	}
	// Reconstruct after the upgrade, with both exchange runtimes still disabled.
	retained, features := composeReferenceAPIKeyGraph(t, c, deps, workers)
	checked, err = retained.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"oauth-server/postgres"}})
	if err != nil || len(checked.Statuses) != 1 || checked.Statuses[0].CurrentVersion != 12 || checked.Statuses[0].RequiredVersion != 12 || checked.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("disabled organization selection lost the complete installed native history", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize reconstructed graph with organization exchange disabled", err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal("compose disabled organization graph", err)
	}
	if !server.Readiness(ctx).Ready {
		t.Fatal("disabled retained graph did not pass actual Reference readiness")
	}
	for _, operation := range server.OpenAPI().Operations() {
		switch operation.Record.OperationID {
		case "identity.oauth-server.token", "identity.oauth-server.introspect", "identity.oauth-server.revoke":
			t.Fatal("retaining organization history advertised disabled OAuth operations")
		}
	}
	api := httptest.NewTLSServer(server.Handler())
	t.Cleanup(api.Close)
	client := api.Client()
	client.Timeout = 5 * time.Second
	for _, operation := range []string{"token", "introspect", "revoke"} {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/oauth2/"+operation, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("check disabled organization exchange route", err)
		}
		_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 16<<10))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || response.StatusCode != http.StatusNotFound {
			t.Fatal("retaining organization history exposed a disabled OAuth route", operation, response.StatusCode)
		}
	}
	if ledgerVersions() != "{1,2,3,4,5,6,7,8,9,10,11,12}" || snapshot() != before {
		t.Fatal("disabled startup or HTTPS requests changed retained USER data or its original history")
	}
}

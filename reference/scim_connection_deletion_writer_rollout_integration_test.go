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
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresSCIMStandalonePatchWriterRolloutHTTPS(t *testing.T) {
	for _, sharedCreate := range []bool{false, true} {
		name := "users-only-native-owner"
		if sharedCreate {
			name = "shared-management-create-owner"
		}
		t.Run(name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, organization: true, scimManagedUsersPatch: true,
				scimManagedCreate: sharedCreate, scimStandalonePatchWriterRollout: true,
			})
		})
	}
}

// Every selected native history keeps its own ledger and transaction modes.
// In particular, the native runner, not ReferenceMigrationApply or raw SQL,
// owns concurrent index execution and any interrupted-index recovery.
func applyReferenceSCIMDeletionNativeMigrations(t *testing.T, ctx context.Context, fixture liveStores, stores reference.StoreSet) {
	t.Helper()
	selected, err := stores.SCIMDeletionMigrations(ctx)
	if err != nil || len(selected) == 0 {
		t.Fatal("select actual native SCIM deletion histories", err)
	}
	db := stdlib.OpenDBFromPool(fixture.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, history := range selected {
		owned, err := backend.ForNamespace(history.Namespace)
		if err != nil {
			t.Fatal("select the permanent native SCIM ledger", err)
		}
		runner, err := migrations.NewRunner(history.Source, owned)
		if err != nil {
			t.Fatal("construct the native SCIM migration runner", err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply the selected native SCIM history", history.Namespace, err)
		}
		want, err := history.Source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got, err := owned.ReadLedger(ctx)
		if err != nil || len(got) != len(want) {
			t.Fatal("native SCIM ledger omitted a selected phase", history.Namespace, err)
		}
		for i, step := range want {
			if got[i].Kind() != migrations.RecordKindMigration || got[i].Version() != step.Version() ||
				got[i].Name() != step.Name() || got[i].Checksum() != step.Checksum() || got[i].Dirty() {
				t.Fatal("native SCIM runner changed a phase identity or retained dirty work", history.Namespace)
			}
		}
	}
	if slices.ContainsFunc(selected, func(history reference.SCIMDeletionMigration) bool {
		return history.Namespace == reference.SCIMConnectionDeletionSettlementMigrationNamespace
	}) {
		measureReferenceSCIMDeletionReadiness(t, ctx, fixture, true, true)
	}
}

func measureReferenceSCIMDeletionReadiness(t *testing.T, ctx context.Context, fixture liveStores, cutover, terminal bool) {
	t.Helper()
	const query = reference.SCIMDeletionStorageQueryForTest
	pool := fixture.pool.Raw()
	var version string
	var triggers, constraints, indexes int
	if err := pool.QueryRow(ctx, `SELECT current_setting('server_version'), (SELECT count(*) FROM pg_catalog.pg_trigger),
 (SELECT count(*) FROM pg_catalog.pg_constraint), (SELECT count(*) FROM pg_catalog.pg_index)`).
		Scan(&version, &triggers, &constraints, &indexes); err != nil {
		t.Fatal("read disposable database catalog sizes", err)
	}
	var plan json.RawMessage
	if err := pool.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, cutover, terminal).Scan(&plan); err != nil {
		t.Fatal("explain the exact selected SCIM readiness query", err)
	}
	var warm [3]time.Duration
	for i := range warm {
		start := time.Now()
		var ready bool
		if err := pool.QueryRow(ctx, query, cutover, terminal).Scan(&ready); err != nil || !ready {
			t.Fatal("selected migrated SCIM readiness query returned unavailable", err)
		}
		warm[i] = time.Since(start)
	}
	t.Logf("PostgreSQL %s catalogs: triggers=%d constraints=%d indexes=%d; cutover=%t terminal=%t; warm client timings=%v; plan=%s",
		version, triggers, constraints, indexes, cutover, terminal, warm, plan)
}

// The harness supplies a genuine signup session, the Prepare graph, and its
// existing HTTPS listener. Rebinding reconstructs the graph on the same primary
// and swaps only that listener's handler; it does not recreate the database.
func proveReferenceSCIMStandalonePatchWriterRollout(t *testing.T, ctx context.Context,
	fixture liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig,
	features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie,
	csrf string, source referenceDirectorySCIMSource, bind referenceDirectorySCIMStartBinding,
) {
	t.Helper()
	if c.SCIMDeletionHistory != reference.SCIMDeletionHistoryPrepare || c.SCIMConnectionDeletionFinalization != nil ||
		c.HTTPManagedSCIMUsersPatch == nil || bind == nil || deps.PostgreSQL != fixture.pool || source.pool != fixture.pool {
		t.Fatal("writer rollout must select Prepare without terminal settlement on the original primary")
	}
	profile := c.HTTPManagedSCIMUsersPatch.Native
	if c.HTTPManagedSCIMCreate != nil {
		shared := referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate)
		profile = &shared
	}
	if profile == nil {
		t.Fatal("selected PATCH graph has no managed native writer")
	}
	assertPhase := func(stores reference.StoreSet, want []string) {
		t.Helper()
		selected, err := stores.SCIMDeletionMigrations(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var namespaces []string
		for _, history := range selected {
			namespaces = append(namespaces, history.Namespace)
		}
		if !slices.Equal(namespaces, want) {
			t.Fatal("selected rollout phase included a later boundary or lost dependency order", namespaces)
		}
	}
	prepareNamespaces := []string{
		reference.SCIMConnectionDeletionPreparationMigrationNamespace,
		reference.SCIMStandalonePreparationMigrationNamespace,
		reference.SCIMStandalonePreparationGuardMigrationNamespace,
	}
	prepared, preparedFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	assertPhase(prepared, prepareNamespaces)
	if err := preparedFeatures.Initialize(ctx); err != nil {
		t.Fatal("reconstruct an upgraded writer after preparation installation", err)
	}
	preparedServer, err := reference.NewServer(serverConfig, deps, preparedFeatures)
	if err != nil || !preparedServer.Readiness(ctx).Ready {
		t.Fatal("prepared standalone PATCH graph is not ready", err)
	}
	measureReferenceSCIMDeletionReadiness(t, ctx, fixture, false, false)
	var cutoverAbsent bool
	if err := fixture.pool.Raw().QueryRow(ctx, `SELECT NOT EXISTS(
 SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='scim' AND p.proname='require_proven_standalone_preparation')`).Scan(&cutoverAbsent); err != nil || !cutoverAbsent {
		t.Fatal("Prepare silently installed the primary-wide writer cutover", err)
	}

	createReferenceSCIMOrganization(t, ctx, features, cookies, csrf, source)
	native, bearer := referenceManagedUsersConnection(t, ctx, c, features, cookies, csrf, source, *profile)
	created, err := native.ExecuteManagedProvisioning(ctx, otpTenant, scim.Request{
		Operation: scim.UserCreate, Credential: authentication.NewBearerCredential(bearer),
		IdempotencyKey: "reference-writer-rollout-user", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"writer-rollout-original"}`),
	})
	var original struct {
		ID string `json:"id"`
	}
	if err != nil || created.Status != http.StatusCreated || json.Unmarshal(created.Body, &original) != nil || original.ID == "" || created.ETag == "" {
		t.Fatal("create the real native User using its genuinely issued managed bearer", err)
	}
	patch := func(version, name string) ([]byte, string) {
		t.Helper()
		body := []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"` + name + `"}]}`)
		request, err := http.NewRequestWithContext(ctx, http.MethodPatch, base+"/scim/v2/Users/"+original.ID, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+bearer)
		request.Header.Set("If-Match", version)
		request.Header.Set("Content-Type", "application/scim+json")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("execute the selected Reference PATCH writer over actual HTTPS", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
		closeErr := response.Body.Close()
		if response.StatusCode != http.StatusOK || response.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 8192 ||
			response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("Set-Cookie") != "" || response.Header.Get("ETag") == "" || bytes.Contains(wire, []byte(bearer)) {
			t.Fatalf("upgraded standalone PATCH failed or changed HTTPS custody: status %d; cleanup %v/%v", response.StatusCode, readErr, closeErr)
		}
		var resource struct {
			ID       string `json:"id"`
			UserName string `json:"userName"`
		}
		if json.Unmarshal(wire, &resource) != nil || resource.ID != original.ID || resource.UserName != name {
			t.Fatal("upgraded PATCH returned another User or lost the requested mutation")
		}
		return wire, response.Header.Get("ETag")
	}
	assertProvenance := func(want int) string {
		t.Helper()
		var total, proven, committed int
		var retained string
		if err := fixture.pool.Raw().QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE m.scim_preparation_organization_id=s.organization_id
  AND m.scim_preparation_provider_id=s.provider_id AND m.scim_preparation_connection_id=s.connection_id
  AND octet_length(m.scim_preparation_profile)=32 AND m.scim_preparation_profile<>decode(repeat('00',32),'hex')
  AND m.scim_preparation_policy_version=$3 AND m.request_preparation_ciphertext IS NOT NULL),
 count(*) FILTER (WHERE c.state='committed'),
 coalesce(jsonb_agg(to_jsonb(m) ORDER BY m.command_id)::text,'[]')
 FROM identity.request_key_mappings m JOIN identity.commands c USING(command_id)
 JOIN scim.users s ON s.tenant_id=m.tenant_id AND s.resource_id=$2
 WHERE m.tenant_id=$1 AND m.route_id='identity.scim.user-patch'`,
			string(otpTenant), original.ID, profile.PolicyVersion).Scan(&total, &proven, &committed, &retained); err != nil || total != want || proven != want || committed != want {
			t.Fatal("actual Reference PATCH did not retain exact native provenance and one committed command per write", err)
		}
		return retained
	}
	first, firstVersion := patch(string(created.ETag), "writer-rollout-prepared")
	if firstVersion == string(created.ETag) {
		t.Fatal("prepared writer did not advance the physical User version")
	}
	beforeCutover := assertProvenance(1)

	c.SCIMDeletionHistory = reference.SCIMDeletionHistoryCutover
	cutover, cutoverFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	assertPhase(cutover, append(slices.Clone(prepareNamespaces), reference.SCIMStandalonePreparationCutoverMigrationNamespace))
	if err := cutoverFeatures.Initialize(ctx); err == nil {
		t.Fatal("cutover graph initialized before its separately selected native guard was installed")
	}
	applyReferenceSCIMDeletionNativeMigrations(t, ctx, fixture, cutover)
	measureReferenceSCIMDeletionReadiness(t, ctx, fixture, true, false)
	if assertProvenance(1) != beforeCutover {
		t.Fatal("native cutover rewrote original authenticated PATCH preparation custody")
	}

	legacyConfig := c
	legacyConfig.SCIMDeletionHistory = 0
	_, legacyFeatures := composeReferenceAPIKeyGraph(t, legacyConfig, deps, workerConfigs)
	if err := legacyFeatures.Initialize(ctx); err == nil {
		t.Fatal("new legacy standalone PATCH process initialized after primary-wide cutover")
	}
	legacyServer, err := reference.NewServer(serverConfig, deps, legacyFeatures)
	if err != nil || legacyServer.Readiness(ctx).Ready {
		t.Fatal("uninitialized legacy writer became ready after cutover", err)
	}
	bind(ctx, c)
	replayed, replayedVersion := patch(string(created.ETag), "writer-rollout-prepared")
	if !bytes.Equal(replayed, first) || replayedVersion != firstVersion || assertProvenance(1) != beforeCutover {
		t.Fatal("reconstructed upgraded writer replaced pre-cutover exact retry custody")
	}
	_, secondVersion := patch(firstVersion, "writer-rollout-cutover")
	if secondVersion == firstVersion {
		t.Fatal("compatible post-cutover PATCH did not advance the same physical User")
	}
	assertProvenance(2)
}

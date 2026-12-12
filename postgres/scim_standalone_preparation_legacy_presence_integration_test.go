//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestSCIMStandalonePreparationLegacyPresence(t *testing.T) {
	ctx, pool, base := newSCIMLegacyPresenceStore(t)
	namespace := "scim-" + strings.Repeat("a", 42) + "A-managed-patch-v1"
	otherNamespace := "scim-" + strings.Repeat("b", 42) + "A-managed-replace-v1"
	for _, value := range []string{namespace, otherNamespace} {
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 VALUES($1,decode(repeat('01',32),'hex'))`, value); err != nil {
			t.Fatal(err)
		}
	}
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "legacy-tenant", 1, "service-account", "PATCH", scimStandalonePatchRoute, false, true)
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "foreign-tenant", 2, "service-account", "PATCH", scimStandalonePatchRoute, false, true)
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "known-tenant", 3, "service-account", "PATCH", scimStandalonePatchRoute, true, true)
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "other-route-tenant", 4, "service-account", "PATCH", "identity.scim.user-put", false, true)
	seedSCIMLegacyPresenceMapping(t, ctx, pool, otherNamespace, "other-namespace-tenant", 5, "service-account", "PATCH", scimStandalonePatchRoute, false, true)
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "other-actor-tenant", 6, "user", "PATCH", scimStandalonePatchRoute, false, true)
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "other-method-tenant", 7, "service-account", "PUT", scimStandalonePatchRoute, false, true)
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "no-ciphertext-tenant", 8, "service-account", "PATCH", scimStandalonePatchRoute, false, false)
	before := snapshotSCIMLegacyPresenceMappings(t, ctx, pool)

	read := func(tenant identity.TenantID) (bool, error) {
		t.Helper()
		tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		return ReadSCIMStandalonePatchLegacyPreparationPresence(ctx, tx, tenant)
	}
	if present, err := read("legacy-tenant"); present || !errors.Is(err, identity.UnavailableError{}) {
		t.Fatal("an absent optional access path must not assert either presence or absence", err)
	}
	source := SCIMStandalonePreparationLegacyPresenceMigrationSource{Base: base, Version: 20}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	step := history[len(history)-1]
	if step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" {
		t.Fatal("legacy access path must be a separate forward-only concurrent index")
	}
	if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
		t.Fatal("install the additive legacy presence access path", err)
	}
	for _, test := range []struct {
		tenant identity.TenantID
		want   bool
	}{
		{"legacy-tenant", true}, {"foreign-tenant", true}, {"known-tenant", false},
		{"other-route-tenant", false}, {"other-namespace-tenant", false}, {"other-actor-tenant", false},
		{"other-method-tenant", false}, {"no-ciphertext-tenant", false}, {"absent-tenant", false},
	} {
		t.Run(string(test.tenant), func(t *testing.T) {
			present, err := read(test.tenant)
			if err != nil || present != test.want {
				t.Fatal("legacy presence did not match the exact tenant and historical native predicate", present, err)
			}
		})
	}
	if after := snapshotSCIMLegacyPresenceMappings(t, ctx, pool); after != before {
		t.Fatal("index installation or observation changed retained mapping/ciphertext bytes")
	}
	t.Run("unusable index fails closed", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `DROP INDEX identity.identity_scim_preparation_legacy_presence;
 CREATE INDEX identity_scim_preparation_legacy_presence ON identity.request_key_mappings(actor_id)`); err != nil {
			t.Fatal("prepare rollback-only wrong access path", err)
		}
		present, err := ReadSCIMStandalonePatchLegacyPreparationPresence(ctx, tx, "legacy-tenant")
		if present || !errors.Is(err, identity.UnavailableError{}) {
			t.Fatal("an unusable selected index must not become an absence claim", err)
		}
	})
	t.Run("absence belongs only to the caller snapshot", func(t *testing.T) {
		tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if present, err := ReadSCIMStandalonePatchLegacyPreparationPresence(ctx, tx, "snapshot-tenant"); present || err != nil {
			t.Fatal("empty caller snapshot did not report absence", err)
		}
		seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "snapshot-tenant", 9, "service-account", "PATCH", scimStandalonePatchRoute, false, true)
		if present, err := ReadSCIMStandalonePatchLegacyPreparationPresence(ctx, tx, "snapshot-tenant"); present || err != nil {
			t.Fatal("observation escaped the caller-owned snapshot", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if present, err := read("snapshot-tenant"); !present || err != nil {
			t.Fatal("a later snapshot did not see newly retained legacy custody", err)
		}
	})
	proveSCIMLegacyPresencePlans(t, ctx, pool, namespace)
}

func newSCIMLegacyPresenceStore(t *testing.T) (context.Context, *database.Pool, SCIMStandalonePreparationProvenanceMigrationSource) {
	t.Helper()
	ctx, pool, _ := newAccountAuthorityStore(t)
	accounts := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	keys := RequestKeyMigrationSource{Base: accounts, Version: 13}
	prepared := RequestKeyPreparationMigrationSource{Base: keys, Version: 14}
	disposition := SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 15, ValidationVersion: 16}
	base := SCIMStandalonePreparationProvenanceMigrationSource{Base: disposition, Version: 17, ValidationVersion: 18, IndexVersion: 19}
	history, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() <= 12 {
			continue
		}
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install committed preparation/provenance history", step.Name(), err)
		}
	}
	return ctx, pool, base
}

func seedSCIMLegacyPresenceMapping(t *testing.T, ctx context.Context, pool *database.Pool,
	namespace, tenant string, n int, actorKind, method, route string, known, retained bool,
) {
	t.Helper()
	var organization, provider, connection, profile, policy any
	if known {
		organization, provider, connection = "AAAAAAAAAAAAAAAAAAAAAg", "provider", "AAAAAAAAAAAAAAAAAAAAAQ"
		profile, policy = []byte(strings.Repeat("p", 32)), "1"
	}
	var preparation, ciphertext any
	if retained {
		preparation, ciphertext = []byte(strings.Repeat("q", 32)), []byte{0x05, 0x06}
	}
	_, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,
 route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,
 request_preparation_ciphertext,scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,
 scim_preparation_profile,scim_preparation_policy_version)
 VALUES($1,$2,'fixture-actor',$4,$5,$6,decode(lpad(to_hex($3::int),64,'0'),'hex'),decode(lpad(to_hex($3::int),32,'0'),'hex'),
 decode(repeat('02',32),'hex'),1,decode('03','hex'),$7,$8,$9,$10,$11,$12,$13::text::numeric)`,
		namespace, tenant, n, actorKind, method, route, preparation, ciphertext, organization, provider, connection, profile, policy)
	if err != nil {
		t.Fatal("insert synthetic retained custody", err)
	}
}

func snapshotSCIMLegacyPresenceMappings(t *testing.T, ctx context.Context, pool *database.Pool) string {
	t.Helper()
	var snapshot string
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id)::text
 FROM identity.request_key_mappings r`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func proveSCIMLegacyPresencePlans(t *testing.T, ctx context.Context, pool *database.Pool, namespace string) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,
 route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT $1,CASE WHEN n<9192 THEN 'dense-legacy-tenant' ELSE 'background-tenant' END,'fixture-actor','service-account','PATCH',
 CASE WHEN n<9192 THEN 'identity.scim.user-patch' ELSE 'identity.scim.user-put' END,
 decode(lpad(to_hex(n),64,'0'),'hex'),decode(lpad(to_hex(n),32,'0'),'hex'),decode(repeat('02',32),'hex'),1,decode('03','hex'),
 decode(repeat('04',32),'hex'),decode('0506','hex') FROM generate_series(1000,25575) n`, namespace); err != nil {
		t.Fatal("populate 8,192 dense legacy and 16,384 unrelated retained mappings", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.request_key_mappings`); err != nil {
		t.Fatal(err)
	}
	type node struct {
		NodeType     string  `json:"Node Type"`
		RelationName string  `json:"Relation Name"`
		IndexName    string  `json:"Index Name"`
		IndexCond    string  `json:"Index Cond"`
		ActualRows   float64 `json:"Actual Rows"`
		ActualLoops  float64 `json:"Actual Loops"`
		RowsRemoved  float64 `json:"Rows Removed by Filter"`
		Plans        []node
	}
	for _, tenant := range []string{"dense-legacy-tenant", "absent-plan-tenant"} {
		wantRows := float64(0)
		if tenant == "dense-legacy-tenant" {
			wantRows = 1
		}
		for sample := range 3 {
			started := time.Now()
			var wire []byte
			if err := pool.Raw().QueryRow(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+readSCIMStandalonePatchLegacyPreparationPresenceSQL,
				tenant, scimStandalonePreparationLegacyPredicateSQL).Scan(&wire); err != nil {
				t.Fatal("measure actual native string-bound tenant presence query", err)
			}
			var plans []struct {
				Plan          node
				ExecutionTime float64 `json:"Execution Time"`
			}
			if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
				t.Fatal("decode native presence query plan", err)
			}
			var selected bool
			var visit func(node)
			visit = func(current node) {
				if current.RelationName == "request_key_mappings" {
					if current.IndexName != "identity_scim_preparation_legacy_presence" || current.ActualRows != wantRows ||
						current.ActualLoops != 1 || current.RowsRemoved != 0 || !strings.Contains(current.IndexCond, "tenant_id") ||
						!strings.Contains(current.IndexCond, " = ") || !strings.Contains(current.IndexCond, tenant) {
						t.Fatalf("presence read was not a bounded selected-index native tenant equality: %s", wire)
					}
					selected = true
				}
				for _, child := range current.Plans {
					visit(child)
				}
			}
			visit(plans[0].Plan)
			if !selected {
				t.Fatalf("selected legacy index did not execute: %s", wire)
			}
			t.Logf("24,576 representative mappings; tenant class %s sample %d server %.3f ms client %s; native string binding; warm sequential isolated fixture", tenant, sample, plans[0].ExecutionTime, time.Since(started))
		}
	}
}

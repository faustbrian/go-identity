//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSCIMStandalonePreparationProvenancePopulatedUpgrade(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	accounts := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	keys := RequestKeyMigrationSource{Base: accounts, Version: 13}
	prepared := RequestKeyPreparationMigrationSource{Base: keys, Version: 14}
	base := SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 15, ValidationVersion: 16}
	source := SCIMStandalonePreparationProvenanceMigrationSource{Base: base, Version: 17, ValidationVersion: 18, IndexVersion: 19}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[:len(history)-3] {
		if step.Version() <= 12 {
			continue
		}
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install original mapping history", step.Version(), err)
		}
	}
	namespace := "scim-" + strings.Repeat("a", 42) + "A-managed-patch-v1"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES($1,decode(repeat('01',32),'hex'))`, namespace); err != nil {
		t.Fatal("install synthetic mapping namespace", err)
	}
	const baseColumns = `namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,
fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext`
	const baseValues = `$1,'tenant-a','scim-actor','service-account','PATCH',$3,
decode(lpad(to_hex($2::int),64,'0'),'hex'),decode(lpad(to_hex($2::int),32,'0'),'hex'),
decode(repeat('02',32),'hex'),1,decode('03','hex'),decode(repeat('04',32),'hex'),decode('0506','hex')`
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(`+baseColumns+`) VALUES(`+baseValues+`)`, namespace, 1, scimStandalonePatchRoute); err != nil {
		t.Fatal("place legacy mapping before upgrade", err)
	}
	for _, step := range history[len(history)-3:] {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install provenance phase", step.Version(), err)
		}
	}
	var legacyIntact, ready bool
	if err := pool.Raw().QueryRow(ctx, `SELECT request_preparation_ciphertext=decode('0506','hex') AND
 num_nonnulls(scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,
              scim_preparation_profile,scim_preparation_policy_version)=0,
 EXISTS(SELECT 1 FROM pg_index i WHERE i.indexrelid='identity.identity_scim_preparation_live_scope'::regclass
  AND i.indrelid='identity.request_key_mappings'::regclass AND i.indisvalid AND i.indisready AND i.indislive)
 FROM identity.request_key_mappings WHERE command_id=decode(lpad('1',32,'0'),'hex')`).Scan(&legacyIntact, &ready); err != nil || !legacyIntact || !ready {
		t.Fatal("upgrade did not keep unknown legacy custody or install its index", err)
	}
	const insert = `INSERT INTO identity.request_key_mappings(` + baseColumns + `,scim_preparation_organization_id,
scim_preparation_provider_id,scim_preparation_connection_id,scim_preparation_profile,scim_preparation_policy_version)
VALUES(` + baseValues + `,$7,'provider',$4,$5,$6::text::numeric)`
	profile := []byte(strings.Repeat("p", 32))
	const organization = "AAAAAAAAAAAAAAAAAAAAAg"
	if _, err := pool.Raw().Exec(ctx, insert, namespace, 2, scimStandalonePatchRoute, "AAAAAAAAAAAAAAAAAAAAAQ", profile, "18446744073709551615", organization); err != nil {
		t.Fatal("new exact provenance mapping rejected", err)
	}
	for _, test := range []struct {
		name, namespace, route, connection, organization string
		profile                                          []byte
		policy                                           any
	}{
		{"partial", namespace, scimStandalonePatchRoute, "AAAAAAAAAAAAAAAAAAAAAQ", organization, profile, nil},
		{"wrong route", namespace, "identity.scim.user-put", "AAAAAAAAAAAAAAAAAAAAAQ", organization, profile, "1"},
		{"noncanonical connection", namespace, scimStandalonePatchRoute, "AAAAAAAAAAAAAAAAAAAAAB", organization, profile, "1"},
		{"noncanonical organization", namespace, scimStandalonePatchRoute, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAB", profile, "1"},
		{"invalid digest", namespace, scimStandalonePatchRoute, "AAAAAAAAAAAAAAAAAAAAAQ", organization, make([]byte, 32), "1"},
		{"invalid revision", namespace, scimStandalonePatchRoute, "AAAAAAAAAAAAAAAAAAAAAQ", organization, profile, "0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := pool.Raw().Exec(ctx, insert, test.namespace, 3, test.route, test.connection, test.profile, test.policy, test.organization)
			var state *pgconn.PgError
			if !errors.As(err, &state) || state.Code != "23514" {
				t.Fatal("invalid provenance did not reach the native shape check", err)
			}
		})
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.request_key_mappings SET scim_preparation_profile=decode(repeat('06',32),'hex')
 WHERE command_id=decode(lpad('2',32,'0'),'hex')`); err == nil {
		t.Fatal("managed SCIM preparation profile was mutable")
	}
	t.Run("request-key native owner", func(t *testing.T) { proveSCIMStandalonePreparationProvenance(t, ctx, pool) })
}

type scimProvenanceFixtureOwner struct{ requestPreparationParticipant }

func (*scimProvenanceFixtureOwner) Descriptor() ContributorDescriptor {
	return standaloneSCIMPatchRegistration().Contributor
}

func proveSCIMStandalonePreparationProvenance(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	registration := standaloneSCIMPatchRegistration()
	scope := RequestKeyScope{TenantID: "tenant-a", ActorID: "native-scim", ActorKind: authorization.SubjectServiceAccount, Method: "PATCH", RouteID: scimStandalonePatchRoute}
	caller := requestKeyCaller(scope)
	key, err := identity.NewIdempotencyKey([]byte("native-scim-original-key"))
	if err != nil {
		t.Fatal(err)
	}
	intent, err := identity.NewRequestIntent([]identity.FeatureField{{Name: "target", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "same-native-intent"}}})
	if err != nil {
		t.Fatal(err)
	}
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, current authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: current.PolicyRevision}, nil
	})}
	keys, err := NewRequestKeyConfig("scim-"+strings.Repeat("b", 42)+"A-managed-patch-v1", [32]byte{8}, policy)
	if err != nil {
		t.Fatal(err)
	}
	config := CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}
	coordinator := func(prepare func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error)) (*Coordinator, *scimProvenanceFixtureOwner) {
		t.Helper()
		owner := &scimProvenanceFixtureOwner{requestPreparationParticipant: requestPreparationParticipant{
			scopeFeatureParticipant: scopeFeatureParticipant{operations: []identity.FeatureOperation{registration.Operation}}, prepare: prepare,
		}}
		registry, err := NewContributorRegistry([]Contributor{owner})
		if err != nil {
			t.Fatal(err)
		}
		c, err := NewCoordinatorWithRequestKeys(pool, registry, config, keys)
		if err != nil {
			t.Fatal(err)
		}
		return c, owner
	}
	// This verifies opaque kernel custody, not the native SCIM cipher.
	wire := []byte{0x72, 0x40, 0xa2}
	var calls int
	c, owner := coordinator(func(_ context.Context, b RequestKeyPreparationBinding, _ identity.RequestIntent) ([]byte, error) {
		calls++
		if b.Scope != scope || b.Feature != registration || b.PolicyVersion != 9 || b.Admission.CommandID == "" {
			t.Fatal("preparation did not receive exact original custody")
		}
		return wire, nil
	})
	provenance := SCIMStandalonePatchPreparationProvenance{
		Scope:   SCIMStandalonePatchPreparationScope{OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg", ProviderID: "provider", ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ"},
		Profile: [32]byte{7},
	}
	first, stored, err := c.ResolvePreparedSCIMStandalonePatch(ctx, scope, key, intent, caller, registration, owner, provenance)
	if err != nil || !bytes.Equal(stored, wire) || calls != 1 {
		t.Fatal("native kernel did not prepare exactly one retained input", err)
	}
	restarted, newOwner := coordinator(func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
		t.Fatal("retained mapping invoked fresh preparation after restart")
		return nil, nil
	})
	again, stored, err := restarted.ResolvePreparedSCIMStandalonePatch(ctx, scope, key, intent, caller, registration, newOwner, provenance)
	if err != nil || again != first || !bytes.Equal(stored, wire) {
		t.Fatal("exact native retry did not retain the mapping and bytes", err)
	}
	changed := provenance
	changed.Profile[0]++
	got, stored, err := restarted.ResolvePreparedSCIMStandalonePatch(ctx, scope, key, intent, caller, registration, newOwner, changed)
	if !errors.Is(err, identity.ConflictError{}) || got != (RequestKeyPreparationBinding{}) || stored != nil {
		t.Fatal("changed native profile did not conflict without disclosing custody", err)
	}
	var exact bool
	args := []any{string(first.Admission.CommandID), string(provenance.Scope.OrganizationID), provenance.Scope.ProviderID, string(provenance.Scope.ConnectionID), provenance.Profile[:], wire}
	if err := pool.Raw().QueryRow(ctx, `SELECT scim_preparation_organization_id=$2 AND scim_preparation_provider_id=$3
 AND scim_preparation_connection_id=$4 AND scim_preparation_profile=$5 AND scim_preparation_policy_version=9
 AND request_preparation_ciphertext=$6 FROM identity.request_key_mappings
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, args...).Scan(&exact); err != nil || !exact {
		t.Fatal("winning native mapping did not atomically retain its exact immutable provenance", err)
	}
	legacyKey, err := identity.NewIdempotencyKey([]byte("native-scim-legacy-key"))
	if err != nil {
		t.Fatal(err)
	}
	legacy, _, err := c.ResolvePreparedRequestKey(ctx, scope, legacyKey, intent, caller, registration, owner)
	if err != nil {
		t.Fatal("original writer could not create legacy-shaped prepared custody", err)
	}
	legacyRetry, original, err := restarted.ResolvePreparedSCIMStandalonePatch(ctx, scope, legacyKey, intent, caller, registration, newOwner, provenance)
	if err != nil || legacyRetry != legacy || !bytes.Equal(original, wire) || calls != 2 {
		t.Fatal("upgrade did not preserve the exact legacy replay", err)
	}
	var stillUnknown bool
	if err := pool.Raw().QueryRow(ctx, `SELECT num_nonnulls(scim_preparation_organization_id,scim_preparation_provider_id,
 scim_preparation_connection_id,scim_preparation_profile,scim_preparation_policy_version)=0 FROM identity.request_key_mappings
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(legacy.Admission.CommandID)).Scan(&stillUnknown); err != nil || !stillUnknown {
		t.Fatal("an exact legacy replay must not assert newly supplied provenance", err)
	}
	proveSCIMStandalonePreparationProvenancePointPlan(t, ctx, pool, first)
}

func proveSCIMStandalonePreparationProvenancePointPlan(t *testing.T, ctx context.Context, pool *database.Pool, binding RequestKeyPreparationBinding) {
	t.Helper()
	// Prior and sibling mappings add cardinality, not valid native authority.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,
 route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT $1,'tenant-a','background-scim','service-account','PATCH','identity.scim.user-patch',decode(lpad(to_hex(n),64,'0'),'hex'),
 decode(lpad(to_hex(n),32,'0'),'hex'),decode(repeat('03',32),'hex'),1,decode('01','hex'),decode(repeat('04',32),'hex'),decode('0506','hex')
 FROM generate_series(1000,3047) AS n`, binding.Namespace); err != nil {
		t.Fatal("populate neighboring request custody", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.request_key_mappings`); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(binding.Admission.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct {
		name, tenant string
		visited      string
	}{{"exact", string(binding.Scope.TenantID), "1"}, {"foreign", "tenant-b", "0"}} {
		for sample := range 3 {
			rows, err := pool.Raw().Query(ctx, `EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) `+readLockedSCIMStandalonePreparationProvenanceSQL,
				raw, binding.Namespace, target.tenant)
			if err != nil {
				t.Fatal(err)
			}
			var plan strings.Builder
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				plan.WriteString(line + "\n")
			}
			rows.Close()
			observed := plan.String()
			matchedRows := strings.Contains(observed, "rows="+target.visited+" loops=1") ||
				strings.Contains(observed, "rows="+target.visited+".00 loops=1")
			point := strings.Contains(observed, "Index Scan using request_key_mappings_command_id_key")
			// With no rows for the foreign tenant in this namespace, the
			// normal planner can instead seek an empty primary-index prefix.
			emptyForeignPrefix := target.name == "foreign" && strings.Contains(observed, "Index Scan using request_key_mappings_pkey") &&
				strings.Contains(observed, "Index Cond: (((namespace)::text = ") && strings.Contains(observed, "((tenant_id)::text = 'tenant-b'") &&
				!strings.Contains(observed, "Rows Removed by Filter:")
			if rows.Err() != nil || (!point && !emptyForeignPrefix) || !matchedRows || !strings.Contains(observed, "Execution Time:") {
				t.Fatalf("%s provenance lookup lost its unique point bound:\n%s", target.name, observed)
			}
			t.Logf("%s provenance point, sample %d:\n%s", target.name, sample+1, observed)
		}
	}
}

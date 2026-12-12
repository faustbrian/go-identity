//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeSignupMaterialObservationNativeQueries(t *testing.T) {
	ctx, pool := signupMaterialObservationDatabase(t)
	codecs := pgtype.NewMap()
	var engine, columns, indexes string
	var commands, registrations, mappings int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
  FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('commands','registration_bindings','request_key_mappings')),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity'
  AND tablename IN ('commands','registration_bindings','request_key_mappings')),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.registration_bindings),
 (SELECT count(*) FROM identity.request_key_mappings)`).Scan(&engine, &columns, &indexes, &commands, &registrations, &mappings); err != nil || commands != 4001 || registrations != 4000 || mappings != 4000 {
		t.Fatal("unexpected representative signup-material corpus", commands, registrations, mappings, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d registrations=%d mappings=%d dense=3960 sparse=40 opaque_input/output_bytes=256", engine, columns, indexes, commands, registrations, mappings)
	t.Log("New statements, no predecessor. Native Go bindings, unforced planner, one discarded warmup and three warm direct executions plus separate EXPLAIN ANALYZE. Subject differs from ingress actor. Root buffers are inclusive; setup and pool acquisition excluded. Opaque corpus bytes do not prove crypto, recovery, commit durability, cold-cache, concurrency or production throughput. Six physical-history point checks precede two independent material reads; the full borrowed observer additionally retains its existing three admission reads.")
	for _, test := range []struct {
		name, tenant, user string
		present            bool
	}{
		{"dense-hit", "signup-material-dense", "user-1", true},
		{"sparse-hit", "signup-material-sparse", "user-3999", true},
		{"dense-miss", "signup-material-dense", "missing-subject", false},
		{"foreign-tenant", "signup-material-sparse", "user-1", false},
		{"ingress-is-not-subject", "signup-material-dense", "unrelated-ingress", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
				t.Fatal(err)
			}
			scope := UserAnonymizeCascadeScope{TenantID: identity.TenantID(test.tenant), UserID: identity.UserID(test.user)}
			for sample := range 4 {
				started := time.Now()
				if err := requireUserAnonymizeSignupMaterialStorage(ctx, tx); err != nil {
					t.Fatal("native physical history was not ready", err)
				}
				readiness := time.Since(started)
				for _, query := range []struct {
					name, sql string
					args      []any
					read      func() (bool, error)
				}{
					{"output", userAnonymizeSignupOutputObservationSQL, []any{test.tenant, test.user}, func() (bool, error) { return readUserAnonymizeSignupOutputPresence(ctx, tx, scope) }},
					{"input", userAnonymizeSignupInputObservationSQL, []any{test.tenant, test.user, signupInputPreparationIdentity[:]}, func() (bool, error) { return readUserAnonymizeSignupInputPresence(ctx, tx, scope) }},
				} {
					values, oids, formats, err := encodeWorkParameters(codecs, query.args)
					if err != nil {
						t.Fatal(err)
					}
					rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
						"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query.sql, values, oids, formats, nil))
					wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
					var plans []scimStandaloneMappingPlan
					if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
						t.Fatal("decode signup material point plan", err)
					}
					assertSignupMaterialObservationPointPlan(t, plans[0].Plan)
					wantRows := float64(0)
					if test.present {
						wantRows = 1
					}
					if plans[0].Plan.ActualRows*plans[0].Plan.ActualLoops != wantRows {
						t.Fatal("material read selected another subject")
					}
					started := time.Now()
					present, err := query.read()
					elapsed := time.Since(started)
					if err != nil || present != test.present {
						t.Fatal("native material presence changed", query.name, present, err)
					}
					if sample > 0 {
						t.Logf("warm_sample=%d class=%s exact_SQL=%s native_bindings=%T,%T extra_bytea=%t OIDs=%v formats=%v matched=%g server_ms=%g client_read=%s readiness_six_queries=%s root_shared_hit=%g root_shared_read=%g", sample, query.name, query.sql, query.args[0], query.args[1], len(query.args) == 3, oids, formats, wantRows, plans[0].ExecutionTime, elapsed, readiness, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
					}
				}
			}
		})
	}
	t.Run("current-admission-and-independent-drain", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		scope := UserAnonymizeCascadeScope{TenantID: "signup-material-dense", UserID: "user-1", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
		selection := UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: testUserAnonymizeContracts()[passwordOutputConsumer], RetentionPolicyVersion: 7}
		observe := func(want userAnonymizeSignupMaterialObservation) {
			t.Helper()
			got, err := observeUserAnonymizeSignupMaterial(ctx, tx, scope, selection)
			if err != nil || got != want {
				t.Fatal("borrowed signup-only observation changed", got, err)
			}
		}
		observe(userAnonymizeSignupMaterialRemaining)
		if _, err := StageUserAnonymizeSignupOutputErasure(ctx, tx, scope, UserAnonymizeSignupOutputSelection{Contract: selection.Contract, RetentionPolicyVersion: 7}); err != nil {
			t.Fatal("dispose output with native current guard", err)
		}
		observe(userAnonymizeSignupMaterialRemaining)
		// Exercise only the native storage guard here. The proof is opaque test
		// material, not the Password owner's separately verified browser proof.
		signupKey, ownerKey := make([]byte, 16), make([]byte, 16)
		signupKey[0], signupKey[15], ownerKey[0], ownerKey[15] = 1, 1, 2, 1
		if tag, err := tx.Exec(ctx, eraseUserAnonymizeSignupInputSQL, string(scope.TenantID), signupKey, ownerKey, []byte("opaque-historical-recovery")); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("dispose original input through existing admission guard", err)
		}
		observe(userAnonymizeSignupMaterialClear)
		var retained bool
		if err := tx.QueryRow(ctx, `SELECT signup_input_recovery_ciphertext IS NOT NULL FROM identity.request_key_mappings WHERE command_id=$1`, signupKey).Scan(&retained); err != nil || !retained {
			t.Fatal("separate historical recovery proof was treated as residue or lost", err)
		}
	})
	t.Run("missing-selected-history-denies-even-an-empty-subject", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		if _, err := tx.Exec(ctx, `ALTER TABLE identity.registration_bindings DROP CONSTRAINT registration_bindings_tenant_id_user_id_key`); err != nil {
			t.Fatal(err)
		}
		if err := requireUserAnonymizeSignupMaterialStorage(ctx, tx); err == nil {
			t.Fatal("missing native subject uniqueness became clearance")
		}
	})
}

func assertSignupMaterialObservationPointPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	var visit func(scimStandaloneMappingPlanNode)
	visit = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" {
			index, predicates := "", []string{}
			switch node.Relation {
			case "registration_bindings":
				index, predicates = "registration_bindings_tenant_id_user_id_key", []string{"tenant_id", "user_id"}
			case "commands":
				index, predicates = "commands_pkey", []string{"tenant_id", "purpose", "command_id"}
			case "request_key_mappings":
				index, predicates = "request_key_mappings_command_id_key", []string{"command_id"}
			default:
				t.Errorf("unexpected material relation %s", node.Relation)
			}
			if (node.NodeType != "Index Scan" && node.NodeType != "Index Only Scan") || node.IndexName != index || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("material point lookup escaped native key: %+v", node)
			}
			for _, predicate := range predicates {
				if !strings.Contains(node.IndexCond, predicate) {
					t.Errorf("material lookup omitted exact %s key", predicate)
				}
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if root.SharedHits+root.SharedReads > 128 {
		t.Error("material point read exceeded 128 root shared-buffer accesses")
	}
}

func signupMaterialObservationDatabase(t *testing.T) (context.Context, *database.Pool) {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	registration := PasswordRegistrationMigrationSource{Base: privacy, Version: 12}
	preparation := PreparationMigrationSource{Base: registration, Version: 13}
	fence := UserAnonymizeFenceMigrationSource{Base: preparation, Version: 14, ValidationVersion: 15}
	cascades := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 16}
	keys := RequestKeyMigrationSource{Base: cascades, Version: 17}
	input := RequestKeyPreparationMigrationSource{Base: keys, Version: 18}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 19, ValidationVersion: 20}
	change := UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 21}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeSignupInputMigrationSource{Base: change, Version: 22})
	steps, err := (UserAnonymizeSignupOutputMigrationSource{Version: 23, ValidationVersion: 24}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = rollbackPreparation(tx)
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	key := []byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	command := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	manifest, err := freezeUserAnonymizeConsumers(testUserAnonymizeContracts())
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 SELECT CASE WHEN g<=3960 THEN 'signup-material-dense' ELSE 'signup-material-sparse' END,'user-'||g::text,
 'suspended',2,2,2,'anonymization-pending' FROM generate_series(1,4000) g;
 WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('01'||lpad(to_hex(g),30,'0'),'hex'),CASE WHEN g<=3960 THEN 'signup-material-dense' ELSE 'signup-material-sparse' END,
 'identity.password.signup',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,4000) g
 UNION ALL SELECT decode('02000000000000000000000000000001','hex'),'signup-material-dense','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),
 CASE WHEN purpose='identity.password.signup' THEN decode('a0','hex') END,CASE WHEN purpose='identity.password.signup' THEN 1 END,
 CASE WHEN purpose='identity.password.signup' THEN 1 END,CASE WHEN purpose='identity.password.signup' THEN 1 END,
 CASE WHEN purpose='identity.password.signup' THEN decode(repeat('5a',256),'hex') END FROM claims;
 INSERT INTO identity.registration_bindings(tenant_id,purpose,command_id,user_id,identifier_id,credential_id)
 SELECT CASE WHEN g<=3960 THEN 'signup-material-dense' ELSE 'signup-material-sparse' END,'identity.password.signup',
 decode('01'||lpad(to_hex(g),30,'0'),'hex'),'user-'||g::text,'identifier-'||g::text,'credential-'||g::text FROM generate_series(1,4000) g;
 INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('signup-material-v1',decode(repeat('04',32),'hex'));
 INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT 'signup-material-v1',CASE WHEN g<=3960 THEN 'signup-material-dense' ELSE 'signup-material-sparse' END,'unrelated-ingress','service-account','POST',
 'identity.password.signup',decode(lpad(to_hex(g),64,'0'),'hex'),decode('01'||lpad(to_hex(g),30,'0'),'hex'),decode(repeat('05',32),'hex'),1,decode('a0','hex'),$1,decode(repeat('6a',256),'hex') FROM generate_series(1,4000) g;
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,
 retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES('signup-material-dense','AgICAgICAgICAgICAgICAg',1,'user-1',decode('02000000000000000000000000000001','hex'),'identity.user.anonymize',
 'identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$2,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
 INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c CROSS JOIN jsonb_array_elements($3::text::jsonb) WITH ORDINALITY AS m(entry,ordinality);
 ANALYZE identity.commands; ANALYZE identity.registration_bindings; ANALYZE identity.request_key_mappings;`, pgx.QueryExecModeSimpleProtocol, signupInputPreparationIdentity[:], lifecycleEventID(command, 0), manifest)
	if err != nil {
		t.Fatal("populate native checked signup-material history", err)
	}
	return ctx, pool
}

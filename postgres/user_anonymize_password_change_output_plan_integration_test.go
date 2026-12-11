//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizePasswordChangeOutputQueriesAtScale(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	registration := PasswordRegistrationMigrationSource{Base: privacy, Version: 12}
	preparation := PreparationMigrationSource{Base: registration, Version: 13}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 14}
	fence := UserAnonymizeFenceMigrationSource{Base: admission, Version: 15, ValidationVersion: 16}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 17})
	signupHistory, err := (UserAnonymizeSignupOutputMigrationSource{Version: 18, ValidationVersion: 19}).Load(ctx)
	if err != nil {
		t.Fatal("load original signup output disposition history", err)
	}
	changeHistory, err := (UserAnonymizePasswordChangeOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil || len(changeHistory) != 2 {
		t.Fatal("load native keyed password-change output disposition history", err)
	}
	// Copy the relevant owner DDL from password/postgres/migrations.go's
	// replacementSchemaSQL and resetMaterialSchemaSQL. Importing that adapter
	// here would introduce a package cycle. No password material is installed.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA identity_password;
CREATE TABLE identity_password.replacements (
 tenant_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN ('identity.password.change','identity.password.reset-complete')),
 user_id identity.directory_id NOT NULL,
 credential_id identity.directory_id NOT NULL,
 before_version identity.version NOT NULL,
 after_version identity.version NOT NULL,
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),
 PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(after_version=before_version+1)
);`); err != nil {
		t.Fatal("install native password replacement custody shape", err)
	}
	for _, step := range append(signupHistory, changeHistory...) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install native named output disposition history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	contracts := testUserAnonymizeContracts()
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	// Native checked custody and harmless opaque bytes model journal width;
	// this fixture does not establish genuine password generation or admission.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 SELECT CASE WHEN g<=5940 THEN 'change-plan-a' ELSE 'change-plan-b' END,'user-'||g::text,
 'suspended',2,2,2,'anonymization-pending' FROM generate_series(1,6000) g;
 WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(prefix||lpad(to_hex(g),30,'0'),'hex'),CASE WHEN g<=5940 THEN 'change-plan-a' ELSE 'change-plan-b' END,
 purpose,decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,6000) g
 CROSS JOIN (VALUES ('01','identity.password.change'),('02','identity.user.anonymize')) purposes(prefix,purpose)
 RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),
 CASE WHEN purpose='identity.password.change' THEN decode('a0','hex') END,
 CASE WHEN purpose='identity.password.change' THEN 2 END,
 CASE WHEN purpose='identity.password.change' THEN 1 END,
 CASE WHEN purpose='identity.password.change' THEN 1 END,
 CASE WHEN purpose='identity.password.change' THEN decode(repeat('5a',256),'hex') END FROM claims;
 INSERT INTO identity_password.replacements
 (tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 SELECT CASE WHEN g<=5940 THEN 'change-plan-a' ELSE 'change-plan-b' END,
 decode('01'||lpad(to_hex(g),30,'0'),'hex'),'identity.password.change','user-'||g::text,'credential-'||g::text,
 1,2,decode(repeat('03',32),'hex') FROM generate_series(1,6000) g;
 INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
 SELECT CASE WHEN g<=5940 THEN 'change-plan-a' ELSE 'change-plan-b' END,
 lpad(g::text,21,'0')||'A',1,'user-'||g::text,decode('02'||lpad(to_hex(g),30,'0'),'hex'),
 'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),1,2,1,2,1,2,
 false,1,7,'change-plan-event-'||g::text,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM generate_series(1,6000) g`); err != nil {
		t.Fatal("populate native committed password changes and pending anonymization custody", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',
 (m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c
 CROSS JOIN jsonb_array_elements($1::text::jsonb) WITH ORDINALITY AS m(entry,ordinality);
 ANALYZE identity.users; ANALYZE identity.commands; ANALYZE identity_password.replacements;
 ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers`, pgx.QueryExecModeSimpleProtocol, manifest); err != nil {
		t.Fatal("populate frozen password consumers and analyze native exact-key relations", err)
	}
	ownerKey := make([]byte, 16)
	ownerKey[0], ownerKey[15] = 2, 1
	ownerCommand, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(ownerKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.user_anonymize_cascades SET trigger_event_id=$3
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`, "change-plan-a", fmt.Sprintf("%021dA", 1), lifecycleEventID(ownerCommand, 0)); err != nil {
		t.Fatal("bind eligible sample to its native original anonymization event", err)
	}
	var engine, columns, indexes string
	var changes, commands, consumers int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_schema,table_name,ordinal_position)
 FROM information_schema.columns WHERE (table_schema,table_name) IN (('identity','commands'),('identity_password','replacements'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity_password','replacements'))),
 (SELECT count(*) FROM identity_password.replacements),(SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity.user_anonymize_consumers)`).Scan(&engine, &columns, &indexes, &changes, &commands, &consumers); err != nil || changes != 6000 || commands != 12000 || consumers != 168000 {
		t.Fatal("unexpected populated native password-change query corpus", changes, commands, consumers, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; changes=%d commands=%d full_manifest_consumers=%d dense_tenant_changes=5940 sparse_tenant_changes=60 synthetic_output_bytes=256 preparation_profile=2", engine, columns, indexes, changes, commands, consumers)
	t.Log("New statements, no predecessor. Native binary text/bytea bindings and unforced planner. One discarded warmup and three warm locked-read samples; eligible erase has rollback-isolated EXPLAIN then actual execution, and one marker-retry plan per erase sample. The original signup marker history, named change guard and frozen password consumer remain installed. EXPLAIN does not expand the guard's internal query plans. Setup/pool acquisition excluded; no genuine cryptographic output, complete erasure/admission latency, commit/durability, cold-cache, concurrency or production-throughput claim.")
	rollback := func(tx pgx.Tx) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if err := tx.Rollback(cleanup); err != nil {
			t.Error("rollback isolated password-change output sample", err)
		}
	}
	for _, test := range []struct {
		name, tenant, user string
		ordinal            uint64
		matched            bool
	}{
		{"dense-hit", "change-plan-a", "user-1", 1, true},
		{"sparse-hit", "change-plan-b", "user-5999", 5999, true},
		{"missing-command", "change-plan-a", "user-1", 6001, false},
		{"wrong-user", "change-plan-a", "user-2", 1, false},
		{"foreign-tenant", "change-plan-b", "user-1", 1, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			id := make([]byte, 16)
			id[0] = 1
			binary.BigEndian.PutUint64(id[8:], test.ordinal)
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, []any{test.tenant, id, test.user})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("exact locked read SQL=%s Go bindings=string,[]byte,string OIDs=%v binary_format=1", lockUserAnonymizePasswordChangeOutputSQL, oids)
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer rollback(tx)
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
						"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+lockUserAnonymizePasswordChangeOutputSQL, values, oids, formats, nil))
					encoded, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
					elapsed := time.Since(started)
					var plans []scimStandaloneMappingPlan
					if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
						t.Fatal("decode native exact password-change point plan", err)
					}
					assertPasswordChangeOutputPointPlan(t, plans[0].Plan)
					want := 0
					if test.matched {
						want = 1
					}
					if plans[0].Plan.ActualRows*plans[0].Plan.ActualLoops != float64(want) {
						t.Fatal("exact password-change read returned another command, tenant or subject")
					}
					rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, lockUserAnonymizePasswordChangeOutputSQL, values, oids, formats, nil))
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]byte, error) {
						var selectedID []byte
						var committed, output, declared bool
						var profile *int16
						var started, provenance, cascade, generation *string
						if err := row.Scan(&selectedID, &committed, &output, &declared, &profile, &started, &provenance, &cascade, &generation); err != nil {
							return nil, err
						}
						if !committed || !output || !declared || profile == nil || *profile != 2 || started == nil || *started != "1" || provenance == nil || *provenance != "1" || cascade != nil || generation != nil {
							return nil, fmt.Errorf("selected password-change output custody changed")
						}
						return selectedID, nil
					})
					if err != nil || len(selected) != want {
						t.Fatal("password-change custody result mismatch", len(selected), err)
					}
					if want == 1 && !bytes.Equal(selected[0], id) {
						t.Fatal("exact point read selected another original password-change command")
					}
					if sample > 0 {
						t.Logf("warm_sample=%d matched=%d server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g", sample, want, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
					}
				}()
			}
		})
	}
	t.Run("eligible-committed-erase-and-marker-retry", func(t *testing.T) {
		const tenant = "change-plan-a"
		cascade := fmt.Sprintf("%021dA", 1)
		id := make([]byte, 16)
		id[0], id[15] = 1, 1
		codecs := pgtype.NewMap()
		values, oids, formats, err := encodeWorkParameters(codecs, []any{tenant, id, cascade, "1"})
		if err != nil {
			t.Fatal(err)
		}
		markerValues, markerOIDs, markerFormats, err := encodeWorkParameters(codecs, []any{tenant, id})
		if err != nil {
			t.Fatal(err)
		}
		for sample := range 4 {
			func() {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer rollback(tx)
				selection := UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
				if admitted, err := LockUserAnonymizeConsumerAdmission(ctx, tx, UserAnonymizeCascadeScope{
					TenantID: tenant, UserID: "user-1", CascadeID: identity.CascadeID(cascade), Generation: 1,
				}, selection); err != nil || admitted.Held {
					t.Fatal("lock real frozen password admission before eligible erase", err)
				}
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'; SAVEPOINT password_change_output_trial`); err != nil {
					t.Fatal(err)
				}
				const preservedCustodySQL = `SELECT
 (to_jsonb(c)-'preparation_ciphertext'-'preparation_ciphertext_generation'-'password_change_output_erased_cascade_id'-'password_change_output_erased_generation')::text,
 to_jsonb(r)::text,
 c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL
 AND c.password_change_output_erased_cascade_id=$3 AND c.password_change_output_erased_generation=1
 FROM identity.commands c JOIN identity_password.replacements r USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.purpose='identity.password.change' AND c.command_id=$2`
				var before, replacementBefore string
				var erased *bool
				if err := tx.QueryRow(ctx, preservedCustodySQL, tenant, id, cascade).Scan(&before, &replacementBefore, &erased); err != nil {
					t.Fatal("read original command and replacement custody", err)
				}
				started := time.Now()
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
					"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+eraseUserAnonymizePasswordChangeOutputSQL, values, oids, formats, nil))
				encoded, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
				elapsed := time.Since(started)
				var plans []scimStandaloneMappingPlan
				if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
					t.Fatal("decode eligible password-change output erase plan", err)
				}
				assertPasswordChangeOutputPointPlan(t, plans[0].Plan)
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT password_change_output_trial`); err != nil {
					t.Fatal(err)
				}
				tag, err := tx.Conn().PgConn().ExecParams(ctx, eraseUserAnonymizePasswordChangeOutputSQL, values, oids, formats, nil).Close()
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("eligible exact password-change output was not erased once under its named guard", tag.RowsAffected(), err)
				}
				var unchanged, replacementUnchanged string
				if err := tx.QueryRow(ctx, preservedCustodySQL, tenant, id, cascade).Scan(&unchanged, &replacementUnchanged, &erased); err != nil || unchanged != before || replacementUnchanged != replacementBefore || erased == nil || !*erased {
					t.Fatal("eligible disposal changed original custody outside its exact output fields", err)
				}
				rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
					"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+readErasedPasswordChangeOutputSQL, markerValues, markerOIDs, markerFormats, nil))
				markerWire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
				var markerPlans []scimStandaloneMappingPlan
				if err != nil || json.Unmarshal(markerWire, &markerPlans) != nil || len(markerPlans) != 1 || markerPlans[0].Plan.ActualRows != 1 {
					t.Fatal("decode exact retained password-change marker point plan", err)
				}
				assertPasswordChangeOutputPointPlan(t, markerPlans[0].Plan)
				rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, readErasedPasswordChangeOutputSQL, markerValues, markerOIDs, markerFormats, nil))
				marker, err := pgx.CollectOneRow(rows, func(row pgx.CollectableRow) ([2]string, error) {
					var retained [2]string
					err := row.Scan(&retained[0], &retained[1])
					return retained, err
				})
				if err != nil || marker != [2]string{cascade, "1"} {
					t.Fatal("exact marker retry lost the staged disposition", err)
				}
				if sample > 0 {
					t.Logf("warm_sample=%d exact_erase_SQL=%s bindings=string,[]byte,string,string OIDs=%v binary_format=1 changed=1 server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g; marker_SQL=%s bindings=string,[]byte OIDs=%v marker_server_ms=%g", sample, eraseUserAnonymizePasswordChangeOutputSQL, oids, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads, readErasedPasswordChangeOutputSQL, markerOIDs, markerPlans[0].ExecutionTime)
				}
			}()
		}
	})
}

func assertPasswordChangeOutputPointPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	commands := false
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			keyed := node.IndexName != "" && strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "command_id")
			switch node.Relation {
			case "replacements":
			case "commands":
				commands = true
				keyed = keyed && strings.Contains(node.IndexCond, "purpose")
			default:
				t.Errorf("unexpected visible password-change point-query relation %s", node.Relation)
			}
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			if !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("password-change point-query work escaped exact keys: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !commands || root.SharedHits+root.SharedReads > 128 {
		t.Error("password-change output query lost its journal point probe or exceeded 128 root shared-buffer accesses")
	}
}

//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeSignupOutputQueriesAtScale(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	registration := PasswordRegistrationMigrationSource{Base: privacy, Version: 12}
	preparation := PreparationMigrationSource{Base: registration, Version: 13}
	fence := UserAnonymizeFenceMigrationSource{Base: preparation, Version: 14, ValidationVersion: 15}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 16})
	history, err := (UserAnonymizeSignupOutputMigrationSource{Version: 17, ValidationVersion: 18}).Load(ctx)
	if err != nil || len(history) != 2 {
		t.Fatal("load native signup output disposition history", err)
	}
	for _, step := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install native named signup disposition guard", err)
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
	// These native checked custody rows and opaque output bytes model storage
	// width only. Genuine signup, crypto, authenticated admission and recovery
	// are exercised by the password module's separate acceptance journey.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 SELECT CASE WHEN g<=5940 THEN 'signup-plan-a' ELSE 'signup-plan-b' END,'user-'||g::text,
 'suspended',2,2,2,'anonymization-pending' FROM generate_series(1,6000) g;
 WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(prefix||lpad(to_hex(g),30,'0'),'hex'),CASE WHEN g<=5940 THEN 'signup-plan-a' ELSE 'signup-plan-b' END,
 purpose,decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,6000) g
 CROSS JOIN (VALUES ('01','identity.password.signup'),('02','identity.user.anonymize')) purposes(prefix,purpose)
 RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),
 CASE WHEN purpose='identity.password.signup' THEN decode('a0','hex') END,
 CASE WHEN purpose='identity.password.signup' THEN 1 END,
 CASE WHEN purpose='identity.password.signup' THEN 1 END,
 CASE WHEN purpose='identity.password.signup' THEN 1 END,
 CASE WHEN purpose='identity.password.signup' THEN decode(repeat('5a',256),'hex') END FROM claims;
 INSERT INTO identity.registration_bindings(tenant_id,purpose,command_id,user_id,identifier_id,credential_id)
 SELECT CASE WHEN g<=5940 THEN 'signup-plan-a' ELSE 'signup-plan-b' END,'identity.password.signup',
 decode('01'||lpad(to_hex(g),30,'0'),'hex'),'user-'||g::text,'identifier-'||g::text,'credential-'||g::text
 FROM generate_series(1,6000) g;
 INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
 SELECT CASE WHEN g<=5940 THEN 'signup-plan-a' ELSE 'signup-plan-b' END,
 lpad(g::text,21,'0')||'A',1,'user-'||g::text,decode('02'||lpad(to_hex(g),30,'0'),'hex'),
 'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),1,2,1,2,1,2,
 false,1,7,'signup-plan-event-'||g::text,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM generate_series(1,6000) g`); err != nil {
		t.Fatal("populate native committed signup and pending anonymization custody", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',
 (m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c
 CROSS JOIN jsonb_array_elements($1::text::jsonb) WITH ORDINALITY AS m(entry,ordinality);
 ANALYZE identity.users; ANALYZE identity.commands; ANALYZE identity.registration_bindings;
 ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers`, pgx.QueryExecModeSimpleProtocol, manifest); err != nil {
		t.Fatal("populate frozen password consumers and analyze native point-query relations", err)
	}
	ownerKey := make([]byte, 16)
	ownerKey[0], ownerKey[15] = 2, 1
	ownerCommand, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(ownerKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.user_anonymize_cascades SET trigger_event_id=$3
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`, "signup-plan-a", fmt.Sprintf("%021dA", 1), lifecycleEventID(ownerCommand, 0)); err != nil {
		t.Fatal("bind the eligible sample to its native original command event", err)
	}
	var engine, columns, indexes string
	var signups, commands, consumers int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('commands','registration_bindings')),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename IN ('commands','registration_bindings')),
 (SELECT count(*) FROM identity.registration_bindings),(SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity.user_anonymize_consumers)`).Scan(&engine, &columns, &indexes, &signups, &commands, &consumers); err != nil || signups != 6000 || commands != 12000 || consumers != 168000 {
		t.Fatal("unexpected populated native signup query corpus", signups, commands, consumers, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; signups=%d commands=%d full_manifest_consumers=%d dense_tenant_signups=5940 sparse_tenant_signups=60 synthetic_output_bytes=256", engine, columns, indexes, signups, commands, consumers)
	t.Log("New statements, no predecessor. Native binary text/bytea bindings and unforced planner. One discarded warmup and three warm locked-read samples; eligible erase has rollback-isolated EXPLAIN then actual execution, and one marker-retry plan per erase sample. The real named guard and frozen password consumer remain installed. EXPLAIN does not expand the guard's internal query plans. Setup/pool acquisition excluded; no genuine cryptographic output, complete erasure/admission latency, commit/durability, cold-cache, concurrency or production-throughput claim.")
	rollback := func(tx pgx.Tx) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if err := tx.Rollback(cleanup); err != nil {
			t.Error("rollback isolated signup output sample", err)
		}
	}
	for _, test := range []struct {
		name, tenant, user string
		ordinal            uint64
	}{
		{"dense-hit", "signup-plan-a", "user-1", 1},
		{"sparse-hit", "signup-plan-b", "user-5999", 5999},
		{"missing-user", "signup-plan-a", "absent", 0},
		{"foreign-tenant", "signup-plan-b", "user-1", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, []any{test.tenant, test.user})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("exact locked read SQL=%s Go bindings=string,string OIDs=%v binary_format=1", lockUserAnonymizeSignupOutputSQL, oids)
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
						"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+lockUserAnonymizeSignupOutputSQL, values, oids, formats, nil))
					encoded, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
					elapsed := time.Since(started)
					var plans []scimStandaloneMappingPlan
					if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
						t.Fatal("decode native signup subject point plan", err)
					}
					assertSignupOutputPointPlan(t, plans[0].Plan)
					want := 0
					if test.ordinal != 0 {
						want = 1
					}
					if plans[0].Plan.ActualRows*plans[0].Plan.ActualLoops != float64(want) {
						t.Fatal("signup output point read returned another tenant or subject")
					}
					rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, lockUserAnonymizeSignupOutputSQL, values, oids, formats, nil))
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]byte, error) {
						var id []byte
						var committed, output, declared bool
						var profile *int16
						var started, provenance, cascade, generation *string
						err := row.Scan(&id, &committed, &output, &declared, &profile, &started, &provenance, &cascade, &generation)
						if !committed || !output || !declared || profile == nil || *profile != 1 || started == nil || *started != "1" || provenance == nil || *provenance != "1" || cascade != nil || generation != nil {
							return nil, fmt.Errorf("selected signup output custody changed")
						}
						return id, err
					})
					if err != nil || len(selected) != want {
						t.Fatal("signup output custody result mismatch", len(selected), err)
					}
					if want == 1 {
						id := make([]byte, 16)
						id[0] = 1
						binary.BigEndian.PutUint64(id[8:], test.ordinal)
						if !bytes.Equal(selected[0], id) {
							t.Fatal("subject point read selected another original signup command")
						}
					}
					if sample > 0 {
						t.Logf("warm_sample=%d matched=%d server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g", sample, want, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
					}
				}()
			}
		})
	}
	t.Run("skip alternate registration origin", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollback(tx)
		for _, suffix := range []string{signupAcceptanceSchemaSQL, emailVerificationSQL, usernameRegistrationSQL} {
			if _, err := tx.Exec(ctx, suffix); err != nil {
				t.Fatal("install the existing supported username registration shape", err)
			}
		}
		if _, err := tx.Exec(ctx, `WITH original AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode('03000000000000000000000000000001','hex'),'signup-plan-a','identity.username.signup',decode(repeat('01',32),'hex'),1,decode('a0','hex'))
 RETURNING command_id,tenant_id,purpose
), prepared AS (
 INSERT INTO identity.commands (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
  result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
  preparation_ciphertext_generation,preparation_ciphertext)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),
  decode('a0','hex'),1,1,1,decode('5a','hex') FROM original RETURNING command_id,tenant_id,purpose
)
 INSERT INTO identity.registration_bindings(tenant_id,purpose,command_id,user_id,identifier_id,credential_id)
 SELECT tenant_id,purpose,command_id,'username-only','username-identifier','username-credential' FROM prepared`); err != nil {
			t.Fatal("persist original prepared username registration custody", err)
		}
		var id []byte
		if err := tx.QueryRow(ctx, lockUserAnonymizeSignupOutputSQL, "signup-plan-a", "username-only").Scan(&id); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("password signup disposal selected another registration operation", err)
		}
	})
	t.Run("eligible-committed-erase-and-marker-retry", func(t *testing.T) {
		const tenant = "signup-plan-a"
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
				if _, err := LockUserAnonymizeConsumerAdmission(ctx, tx, UserAnonymizeCascadeScope{
					TenantID: tenant, UserID: "user-1", CascadeID: identity.CascadeID(cascade), Generation: 1,
				}, selection); err != nil {
					t.Fatal("lock real frozen password admission before eligible erase", err)
				}
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'; SAVEPOINT signup_output_trial`); err != nil {
					t.Fatal(err)
				}
				var before string
				if err := tx.QueryRow(ctx, `SELECT (to_jsonb(c)-'preparation_ciphertext'-'preparation_ciphertext_generation'-'signup_output_erased_cascade_id'-'signup_output_erased_generation')::text
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='identity.password.signup' AND command_id=$2`, tenant, id).Scan(&before); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
					"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+eraseUserAnonymizeSignupOutputSQL, values, oids, formats, nil))
				encoded, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
				elapsed := time.Since(started)
				var plans []scimStandaloneMappingPlan
				if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
					t.Fatal("decode eligible signup output erase plan", err)
				}
				assertSignupOutputPointPlan(t, plans[0].Plan)
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT signup_output_trial`); err != nil {
					t.Fatal(err)
				}
				tag, err := tx.Conn().PgConn().ExecParams(ctx, eraseUserAnonymizeSignupOutputSQL, values, oids, formats, nil).Close()
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("eligible original signup output was not erased once under its named guard", tag.RowsAffected(), err)
				}
				var unchanged string
				var exact bool
				if err := tx.QueryRow(ctx, `SELECT
 (to_jsonb(c)-'preparation_ciphertext'-'preparation_ciphertext_generation'-'signup_output_erased_cascade_id'-'signup_output_erased_generation')::text,
 preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND signup_output_erased_cascade_id=$3 AND signup_output_erased_generation=1
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='identity.password.signup' AND command_id=$2`, tenant, id, cascade).Scan(&unchanged, &exact); err != nil || unchanged != before || !exact {
					t.Fatal("eligible disposal changed original journal custody outside its output fields", err)
				}
				rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
					"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+readErasedSignupOutputSQL, markerValues, markerOIDs, markerFormats, nil))
				markerWire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
				var markerPlans []scimStandaloneMappingPlan
				if err != nil || json.Unmarshal(markerWire, &markerPlans) != nil || len(markerPlans) != 1 || markerPlans[0].Plan.ActualRows != 1 {
					t.Fatal("decode exact retained signup marker point plan", err)
				}
				assertSignupOutputPointPlan(t, markerPlans[0].Plan)
				if retained, err := hasErasedPasswordOutput(ctx, tx, readErasedSignupOutputSQL, tenant, id); err != nil || !retained {
					t.Fatal("original marker retry did not recover the staged exact disposition", err)
				}
				if sample == 0 {
					_, err := tx.Exec(ctx, `UPDATE identity.commands SET signup_output_erased_cascade_id=NULL,signup_output_erased_generation=NULL
 WHERE tenant_id=$1 AND purpose='identity.password.signup' AND command_id=$2`, tenant, id)
					pgErr, ok := err.(*pgconn.PgError)
					if !ok || pgErr.Code != "23514" || pgErr.ConstraintName != "identity_signup_output_disposition_guard" {
						t.Fatal("native disposition evidence must be one-way", err)
					}
				}
				if sample > 0 {
					t.Logf("warm_sample=%d exact_erase_SQL=%s bindings=string,[]byte,string,string OIDs=%v binary_format=1 changed=1 server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g; marker_SQL=%s marker_server_ms=%g", sample, eraseUserAnonymizeSignupOutputSQL, oids, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads, readErasedSignupOutputSQL, markerPlans[0].ExecutionTime)
				}
			}()
		}
	})
}

func assertSignupOutputPointPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	commands := false
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			keyed := strings.Contains(node.IndexCond, "tenant_id")
			switch node.Relation {
			case "registration_bindings":
				keyed = keyed && node.IndexName == "registration_bindings_tenant_id_user_id_key" && strings.Contains(node.IndexCond, "user_id")
			case "commands":
				commands = true
				keyed = keyed && node.IndexName == "commands_pkey" && strings.Contains(node.IndexCond, "purpose") && strings.Contains(node.IndexCond, "command_id")
			default:
				t.Errorf("unexpected visible signup point-query relation %s", node.Relation)
			}
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			if !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("signup point-query work escaped exact keys: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !commands || root.SharedHits+root.SharedReads > 128 {
		t.Error("signup output query lost its journal point probe or exceeded 128 root shared-buffer accesses")
	}
}

//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizePasswordChangeInputObservationNative(t *testing.T) {
	ctx, pool, scope, selection := passwordChangeInputObservationDatabase(t)
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	observe := func(t *testing.T, tx pgx.Tx, want UserAnonymizePasswordChangeInputObservation) {
		t.Helper()
		got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, scope, selection)
		if err != nil || got != want {
			t.Fatal("original subject input observation changed", got, err)
		}
	}
	t.Run("last-retained-input-erase-and-rollback", func(t *testing.T) {
		tx := begin(t)
		before := passwordChangeInputObservationSnapshot(t, ctx, tx, scope)
		observe(t, tx, UserAnonymizePasswordChangeInputObservationRemaining)
		if passwordChangeInputObservationSnapshot(t, ctx, tx, scope) != before {
			t.Fatal("non-mutating input observation changed custody or pending admission")
		}
		got, err := StageUserAnonymizePasswordChangeInputErasure(ctx, tx, scope, passwordChangeInputObservationCommand(3960), UserAnonymizePasswordChangeInputSelection{
			Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
		})
		if err != nil || got.Status != UserAnonymizePasswordChangeInputStaged {
			t.Fatal("native same-transaction input erase failed", got, err)
		}
		observe(t, tx, UserAnonymizePasswordChangeInputObservationClear)
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		tx = begin(t)
		observe(t, tx, UserAnonymizePasswordChangeInputObservationRemaining)
		if passwordChangeInputObservationSnapshot(t, ctx, tx, scope) != before {
			t.Fatal("rollback failed to restore retained input or changed admission")
		}
	})
	t.Run("hold-foreign-and-missing-history", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
			t.Fatal(err)
		}
		// A hold prevents even catalog inspection of the missing read index.
		if _, err := tx.Exec(ctx, `DROP INDEX identity.request_key_mappings_password_change_live_input`); err != nil {
			t.Fatal(err)
		}
		observe(t, tx, UserAnonymizePasswordChangeInputObservationHeld)
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
			t.Fatal(err)
		}
		if got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, scope, selection); got != 0 || err == nil {
			t.Fatal("missing selected storage became clearance", got, err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		for _, change := range []func(*UserAnonymizeCascadeScope, *UserAnonymizeConsumerSelection){
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.UserID = "other-subject" },
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) {
				s.TenantID = "input-observation-sparse"
			},
			func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.Generation++ },
			func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.Contract.Version++ },
		} {
			tx := begin(t)
			foreignScope, foreignSelection := scope, selection
			change(&foreignScope, &foreignSelection)
			if got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, foreignScope, foreignSelection); got != 0 || err == nil {
				t.Fatal("foreign admission projected input clearance", got, err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("prepared-insert-serializes-with-pending-admission", func(t *testing.T) {
		pending := begin(t)
		if _, err := pending.Exec(ctx, `UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending'
 WHERE tenant_id='input-observation-dense' AND user_id='late-prepared-user'`); err != nil {
			t.Fatal(err)
		}
		insert := begin(t)
		var writerPID uint32
		writerPID = insert.Conn().PgConn().PID()
		finished := make(chan error, 1)
		writeContext, cancelWrite := context.WithTimeout(ctx, 3*time.Second)
		joined := false
		defer func() {
			cancelWrite()
			_ = rollbackPreparation(pending)
			if !joined {
				<-finished
			}
			_ = rollbackPreparation(insert)
		}()
		go func() {
			// These opaque bytes model already completed native preparation;
			// cryptographic admission/recovery belongs to the Reference fixture.
			_, err := insert.Exec(writeContext, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES('input-observation','input-observation-dense','late-prepared-user','user','POST','identity.password.change',
 decode(repeat('fe',32),'hex'),decode(repeat('fe',16),'hex'),decode(repeat('01',32),'hex'),1,decode('a0','hex'),$1,decode(repeat('09',64),'hex'))`, passwordChangeInputPreparationIdentity[:])
			finished <- err
		}()
		// Check the actual lock wait, not a timing-only assumption that the
		// goroutine has reached its insert. No unrelated process is inspected.
		wait, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		for {
			var blocked bool
			if err := pool.Raw().QueryRow(wait, `SELECT cardinality(pg_catalog.pg_blocking_pids($1))>0`, int32(writerPID)).Scan(&blocked); err != nil {
				t.Fatal("prepared insert did not reach the root-user fence", err)
			}
			if blocked {
				break
			}
			select {
			case err := <-finished:
				joined = true
				t.Fatal("prepared input bypassed the pending root lock", err)
			case <-wait.Done():
				t.Fatal("prepared insertion did not wait for admission")
			case <-time.After(time.Millisecond):
			}
		}
		if err := pending.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-finished:
			joined = true
			var denied *pgconn.PgError
			if !errors.As(err, &denied) || denied.Code != "23514" {
				t.Fatal("late prepared input survived committed pending admission", err)
			}
		case <-ctx.Done():
			t.Fatal("late prepared insertion did not finish")
		}
		if err := insert.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var retained int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE command_id=decode(repeat('fe',16),'hex')`).Scan(&retained); err != nil || retained != 0 {
			t.Fatal("denied late preparation retained an input mapping", retained, err)
		}
	})
	t.Run("bounded-native-query-plans", func(t *testing.T) {
		probePasswordChangeInputObservationPlans(t, ctx, pool, scope, selection)
	})
}

func passwordChangeInputObservationCommand(ordinal int) identity.CommandID {
	key := make([]byte, 16)
	key[0], key[14], key[15] = 1, byte(ordinal>>8), byte(ordinal)
	return identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
}

func passwordChangeInputObservationDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, UserAnonymizeConsumerSelection) {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 15}
	fence := UserAnonymizeFenceMigrationSource{Base: admission, Version: 16, ValidationVersion: 17}
	cascades := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18}
	keys := RequestKeyMigrationSource{Base: cascades, Version: 19}
	input := RequestKeyPreparationMigrationSource{Base: keys, Version: 20}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 21, ValidationVersion: 22}
	installUnlinkPreparationHistory(t, ctx, pool, shared)
	// Exact native replacement shape, without a cyclic password/postgres import.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA identity_password;
CREATE TABLE identity_password.replacements (
 tenant_id identity.directory_id NOT NULL,command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN ('identity.password.change','identity.password.reset-complete')),
 user_id identity.directory_id NOT NULL,credential_id identity.directory_id NOT NULL,
 before_version identity.version NOT NULL,after_version identity.version NOT NULL,
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(after_version=before_version+1));`); err != nil {
		t.Fatal(err)
	}
	erasure := UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 23}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizePasswordChangeInputObservationMigrationSource{Base: erasure, Version: 24, IndexVersion: 25})
	scope := UserAnonymizeCascadeScope{TenantID: "input-observation-dense", UserID: "input-observation-user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	contracts := testUserAnonymizeContracts()
	selection := UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2}
	markerID := identity.CommandID(base64.RawURLEncoding.EncodeToString(marker))
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('input-observation-dense','input-observation-user','active',2),
 ('input-observation-sparse','input-observation-user','active',2),
 ('input-observation-dense','late-prepared-user','active',2);
INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('input-observation',decode(repeat('04',32),'hex'));
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('01'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n<=3960 THEN 'input-observation-dense' ELSE 'input-observation-sparse' END,
 'identity.password.change',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,4000) n
 UNION ALL SELECT $1,'input-observation-dense','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now() FROM claims;
INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 SELECT tenant_id,command_id,purpose,'input-observation-user','password',1,2,decode(repeat('03',32),'hex')
 FROM identity.commands WHERE purpose='identity.password.change';
INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT 'input-observation',tenant_id,'input-observation-user','user','POST',purpose,
 decode(lpad(encode(command_id,'hex'),64,'0'),'hex'),command_id,decode(repeat('01',32),'hex'),1,decode('a0','hex'),$2,decode(repeat('09',256),'hex')
 FROM identity.commands WHERE purpose='identity.password.change';
UPDATE identity.users SET status='suspended',authority_version=2,privacy_epoch=2,privacy_disposition='anonymization-pending'
 WHERE tenant_id='input-observation-dense' AND user_id='input-observation-user';
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES('input-observation-dense',$3,1,'input-observation-user',$1,'identity.user.anonymize',
 'identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$4,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT 'input-observation-dense',$3,1,m.ordinality-1,m.entry->>'consumer_id',
 (m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM jsonb_array_elements($5::text::jsonb) WITH ORDINALITY AS m(entry,ordinality);
UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$1
 WHERE tenant_id='input-observation-dense' AND command_id<decode('01'||lpad(to_hex(3960),30,'0'),'hex');
ANALYZE identity.request_key_mappings; ANALYZE identity.commands; ANALYZE identity_password.replacements;`,
		pgx.QueryExecModeSimpleProtocol, marker, passwordChangeInputPreparationIdentity[:], string(scope.CascadeID), lifecycleEventID(markerID, 0), manifest); err != nil {
		t.Fatal("populate native typed input history and pending admission", err)
	}
	return ctx, pool, scope, selection
}

func passwordChangeInputObservationSnapshot(t *testing.T, ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) string {
	t.Helper()
	var snapshot string
	if err := tx.QueryRow(ctx, `SELECT md5(
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY command_id)::text FROM identity.request_key_mappings m)
 ||(SELECT to_jsonb(c)::text FROM identity.user_anonymize_cascades c WHERE tenant_id=$1 AND user_id=$2)
 ||(SELECT jsonb_agg(to_jsonb(n) ORDER BY ordinal)::text FROM identity.user_anonymize_consumers n))`, string(scope.TenantID), string(scope.UserID)).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func probePasswordChangeInputObservationPlans(t *testing.T, ctx context.Context, pool *database.Pool, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) {
	t.Helper()
	var engine, columns, indexes string
	var mappings, live, commands, replacements int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_schema,table_name,ordinal_position)
  FROM information_schema.columns WHERE (table_schema,table_name) IN (('identity','request_key_mappings'),('identity','commands'),('identity_password','replacements'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
  WHERE (schemaname,tablename) IN (('identity','request_key_mappings'),('identity','commands'),('identity_password','replacements'))),
 (SELECT count(*) FROM identity.request_key_mappings),
 (SELECT count(*) FROM identity.request_key_mappings WHERE request_preparation_ciphertext IS NOT NULL),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity_password.replacements)`).Scan(&engine, &columns, &indexes, &mappings, &live, &commands, &replacements); err != nil || mappings != 4000 || live != 41 || commands != 4001 || replacements != 4000 {
		t.Fatal("unexpected high-history live-input query corpus", mappings, live, commands, replacements, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s mappings=%d live=%d commands=%d replacements=%d dense=3960 sparse=40 opaque_input_bytes=256", engine, columns, indexes, mappings, live, commands, replacements)
	t.Log("New query, no predecessor. Native Go bindings; unforced planner. 3959 genuinely guarded input dispositions precede one dense retained tail. One discarded warmup and three warm direct executions plus separate EXPLAIN ANALYZE. No crypto, cold-cache, production-throughput or full Password-closure claim. Five bounded catalog reads precede one live candidate; borrowed observer additionally uses the existing three admission reads.")
	codecs := pgtype.NewMap()
	for _, variant := range []struct {
		name, tenant, user string
		found              bool
	}{
		{"dense-retained-tail", "input-observation-dense", "input-observation-user", true},
		{"sparse-retained", "input-observation-sparse", "input-observation-user", true},
		{"dense-absent", "input-observation-dense", "missing-subject", false},
		{"foreign-tenant", "missing-tenant", "input-observation-user", false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			for sample := range 4 {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = rollbackPreparation(tx) }()
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
					t.Fatal(err)
				}
				if err := requireUserAnonymizePasswordChangeInputObservationStorage(ctx, tx); err != nil {
					t.Fatal("native input storage is not ready", err)
				}
				args := []any{variant.tenant, variant.user, passwordChangeInputPreparationIdentity[:]}
				values, oids, formats, err := encodeWorkParameters(codecs, args)
				if err != nil {
					t.Fatal(err)
				}
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePasswordChangeInputObservationSQL, values, oids, formats, nil))
				wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
				var plans []scimStandaloneMappingPlan
				if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
					t.Fatal("decode native live-input plan", err)
				}
				assertPasswordChangeInputObservationPlan(t, plans[0].Plan)
				started := time.Now()
				rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, userAnonymizePasswordChangeInputObservationSQL, values, oids, formats, nil))
				observed, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (bool, error) {
					var committed, owned, native, present, shape bool
					err := row.Scan(&committed, &owned, &native, &present, &shape)
					return committed && owned && native && present && shape, err
				})
				elapsed := time.Since(started)
				want := 0
				if variant.found {
					want = 1
				}
				if err != nil || len(observed) != want || want == 1 && !observed[0] {
					t.Fatal("live input query changed native custody", err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				if sample > 0 {
					t.Logf("warm_sample=%d exact_SQL=%s Go_bindings=string,string,[]byte OIDs=%v formats=%v matched=%d server_ms=%g client_read=%s root_shared_hit=%g root_shared_read=%g", sample, userAnonymizePasswordChangeInputObservationSQL, oids, formats, want, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
				}
			}
		})
	}
	t.Run("fully-drained-dense-history", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		if _, err := StageUserAnonymizePasswordChangeInputErasure(ctx, tx, scope, passwordChangeInputObservationCommand(3960), UserAnonymizePasswordChangeInputSelection{Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion}); err != nil {
			t.Fatal(err)
		}
		for sample := range 4 {
			values, oids, formats, err := encodeWorkParameters(codecs, []any{string(scope.TenantID), string(scope.UserID), passwordChangeInputPreparationIdentity[:]})
			if err != nil {
				t.Fatal(err)
			}
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePasswordChangeInputObservationSQL, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal(err)
			}
			assertPasswordChangeInputObservationPlan(t, plans[0].Plan)
			started := time.Now()
			got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, scope, selection)
			elapsed := time.Since(started)
			if err != nil || got != UserAnonymizePasswordChangeInputObservationClear {
				t.Fatal("disposed history prevented or fabricated clearance", got, err)
			}
			if sample > 0 {
				t.Logf("drained_warm_sample=%d server_ms=%g full_borrowed_observer=%s root_shared_hit=%g root_shared_read=%g", sample, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
			}
		}
	})
}

func assertPasswordChangeInputObservationPlan(t *testing.T, node scimStandaloneMappingPlanNode) {
	t.Helper()
	if node.NodeType == "Seq Scan" || strings.Contains(node.NodeType, "Sort") || node.ActualRows*node.ActualLoops > 1 || node.Removed*node.ActualLoops > 1 {
		t.Fatalf("live input observation scanned historical custody: %+v", node)
	}
	if node.Relation == "request_key_mappings" && node.IndexName != "request_key_mappings_password_change_live_input" {
		t.Fatal("live input did not use its subject-leading partial index", node.IndexName)
	}
	for _, child := range node.Plans {
		assertPasswordChangeInputObservationPlan(t, child)
	}
}

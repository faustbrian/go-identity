//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeSessionApplicationQueriesAtScale(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	fence := UserAnonymizeFenceMigrationSource{Base: base, Version: 12, ValidationVersion: 13}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 14})
	history, err := (UserAnonymizeSessionApplicationMigrationSource{Version: 15}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load native session application history", err)
	}
	install, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := install.Exec(ctx, history[0].UpSQL()); err != nil {
		_ = install.Rollback(ctx)
		t.Fatal("install native session application table and guards", err)
	}
	if err := install.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	contracts := testUserAnonymizeContracts()
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	contract := contracts["identity/session"]
	cacheContract := contracts["identity/session/valkey"]
	localeContract := contracts["identity/i18n"]
	// Retain the native constraints and full frozen consumer manifest. The
	// synthetic journal/application bytes model storage width, not authenticated
	// acknowledgements, original admission or authority to settle a consumer.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,user_id,'active',1 FROM
 (VALUES ('application-plan-a'),('application-plan-b')) tenants(tenant)
 CROSS JOIN (VALUES ('subject'),('neighbor')) users(user_id);
 WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),CASE WHEN g<=5940 THEN 'application-plan-a' ELSE 'application-plan-b' END,
 'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,6000) g RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims;
 INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
 SELECT CASE WHEN g<=5940 THEN 'application-plan-a' ELSE 'application-plan-b' END,
 lpad(g::text,21,'0')||'A',1,CASE WHEN g%2=1 THEN 'subject' ELSE 'neighbor' END,
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,g,g+1,false,1,7,'application-plan-event-'||g::text,
 'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM generate_series(1,6000) g`); err != nil {
		t.Fatal("populate native command and cascade parents", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT p.tenant_id,p.cascade_id,p.generation,c.ordinality-1,c.entry->>'consumer_id',
 (c.entry->>'contract_version')::bigint,decode(c.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades p
 CROSS JOIN jsonb_array_elements($1::text::jsonb) WITH ORDINALITY AS c(entry,ordinality)`, manifest); err != nil {
		t.Fatal("populate full frozen native consumer manifests", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications
 (tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 SELECT tenant_id,cascade_id,generation,'identity/session',
 sha256(convert_to('application-'||g::text,'UTF8')),1,now()
 FROM identity.user_anonymize_cascades c JOIN generate_series(1,5999) g ON c.cascade_id=lpad(g::text,21,'0')||'A';
 ANALYZE identity.user_anonymize_cascades;
 ANALYZE identity.user_anonymize_consumers;
 ANALYZE identity.user_anonymize_consumer_applications`); err != nil {
		t.Fatal("populate and analyze retained native applications", err)
	}
	cacheHistory, err := (UserAnonymizeCacheApplicationMigrationSource{Version: 16, ValidationVersion: 17}).Load(ctx)
	if err != nil || len(cacheHistory) != 2 {
		t.Fatal("load native cache application expansion and validation", err)
	}
	for _, step := range cacheHistory {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("expand and validate populated native application history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications
 (tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 SELECT tenant_id,cascade_id,generation,'identity/session/valkey',
 sha256(convert_to('cache-application-'||g::text,'UTF8')),1,now()
 FROM identity.user_anonymize_cascades c JOIN generate_series(1,5999) g ON c.cascade_id=lpad(g::text,21,'0')||'A';
 ANALYZE identity.user_anonymize_consumer_applications`); err != nil {
		t.Fatal("populate distinct retained cache owner applications", err)
	}
	localeHistory, err := (UserAnonymizeLocaleApplicationMigrationSource{Version: 18, ValidationVersion: 19}).Load(ctx)
	if err != nil || len(localeHistory) != 2 {
		t.Fatal("load native locale application expansion and validation", err)
	}
	for _, step := range localeHistory {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("expand and validate populated native application history for locale", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications
 (tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 SELECT tenant_id,cascade_id,generation,'identity/i18n',
 sha256(convert_to('locale-application-'||g::text,'UTF8')),1,now()
 FROM identity.user_anonymize_cascades c JOIN generate_series(1,5999) g ON c.cascade_id=lpad(g::text,21,'0')||'A';
 ANALYZE identity.user_anonymize_consumer_applications`); err != nil {
		t.Fatal("populate distinct retained locale owner applications", err)
	}
	var engine, columns, indexes string
	var cascades, consumers, applications, sessionApplications, cacheApplications, localeApplications int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('user_anonymize_cascades','user_anonymize_consumers','user_anonymize_consumer_applications')),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity'
 AND tablename IN ('user_anonymize_cascades','user_anonymize_consumers','user_anonymize_consumer_applications')),
 (SELECT count(*) FROM identity.user_anonymize_cascades),
 (SELECT count(*) FROM identity.user_anonymize_consumers),
 (SELECT count(*) FROM identity.user_anonymize_consumer_applications),
 (SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE consumer_id='identity/session'),
 (SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE consumer_id='identity/session/valkey'),
 (SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE consumer_id='identity/i18n')`).Scan(&engine, &columns, &indexes, &cascades, &consumers, &applications, &sessionApplications, &cacheApplications, &localeApplications); err != nil ||
		cascades != 6000 || consumers != 168000 || applications != 17997 || sessionApplications != 5999 || cacheApplications != 5999 || localeApplications != 5999 {
		t.Fatal("unexpected populated native application corpus", cascades, consumers, applications, sessionApplications, cacheApplications, localeApplications, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; cascades=%d full_manifest_consumers=%d applications=%d session_applications=%d cache_applications=%d locale_applications=%d; dense_tenant_cascades=5940 sparse_tenant_cascades=60 frozen_manifest_size=28", engine, columns, indexes, cascades, consumers, applications, sessionApplications, cacheApplications, localeApplications)
	t.Log("New statements, no predecessor. Native binary text/int64/bytea bindings and unforced planner. One discarded warmup and three warm serial read samples; each consumer has one rollback-isolated EXPLAIN INSERT and an actual INSERT after savepoint rollback. Read probes permit the exact cascade's <=28 frozen consumer rows through an ordinal index. Setup/pool acquisition excluded; client time includes EXPLAIN encoding/transfer. No authenticated acknowledgement, complete Apply/admission latency, commit/durability, cold-cache, concurrent or production-throughput claim.")
	rollback := func(tx pgx.Tx) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if err := tx.Rollback(cleanup); err != nil {
			t.Error("rollback isolated application query sample", err)
		}
	}
	for _, test := range []struct {
		name, tenant, generation, user, retention string
		ordinal                                   int
		version                                   int64
		fingerprint                               []byte
		want                                      int
		owner                                     string
	}{
		{"dense-hit", "application-plan-a", "1", "subject", "7", 1, int64(contract.Version), contract.Fingerprint[:], 1, "session"},
		{"sparse-hit", "application-plan-b", "1", "subject", "7", 5999, int64(contract.Version), contract.Fingerprint[:], 1, "session"},
		{"missing-application", "application-plan-b", "1", "neighbor", "7", 6000, int64(contract.Version), contract.Fingerprint[:], 0, "session"},
		{"wrong-tenant", "application-plan-b", "1", "subject", "7", 1, int64(contract.Version), contract.Fingerprint[:], 0, "session"},
		{"missing-cascade", "application-plan-a", "1", "subject", "7", 7000, int64(contract.Version), contract.Fingerprint[:], 0, "session"},
		{"wrong-generation", "application-plan-a", "2", "subject", "7", 1, int64(contract.Version), contract.Fingerprint[:], 0, "session"},
		{"wrong-user", "application-plan-a", "1", "neighbor", "7", 1, int64(contract.Version), contract.Fingerprint[:], 0, "session"},
		{"wrong-retention", "application-plan-a", "1", "subject", "8", 1, int64(contract.Version), contract.Fingerprint[:], 0, "session"},
		{"wrong-contract-version", "application-plan-a", "1", "subject", "7", 1, int64(contract.Version) + 1, contract.Fingerprint[:], 0, "session"},
		{"wrong-contract-fingerprint", "application-plan-a", "1", "subject", "7", 1, int64(contract.Version), bytes.Repeat([]byte{0x5D}, 32), 0, "session"},
		{"cache-dense-hit", "application-plan-a", "1", "subject", "7", 1, int64(cacheContract.Version), cacheContract.Fingerprint[:], 1, "cache"},
		{"cache-wrong-user", "application-plan-a", "1", "neighbor", "7", 1, int64(cacheContract.Version), cacheContract.Fingerprint[:], 0, "cache"},
		{"locale-dense-hit", "application-plan-a", "1", "subject", "7", 1, int64(localeContract.Version), localeContract.Fingerprint[:], 1, "locale"},
		{"locale-sparse-hit", "application-plan-b", "1", "subject", "7", 5999, int64(localeContract.Version), localeContract.Fingerprint[:], 1, "locale"},
		{"locale-missing-application", "application-plan-b", "1", "neighbor", "7", 6000, int64(localeContract.Version), localeContract.Fingerprint[:], 0, "locale"},
	} {
		t.Run(test.name, func(t *testing.T) {
			query, digestPrefix := readUserAnonymizeSessionApplicationSQL, "application-"
			switch test.owner {
			case "cache":
				query, digestPrefix = readUserAnonymizeSessionCacheApplicationSQL, "cache-application-"
			case "locale":
				query, digestPrefix = readUserAnonymizeLocaleApplicationSQL, "locale-application-"
			}
			args := []any{test.tenant, fmt.Sprintf("%021dA", test.ordinal), test.generation, test.user, test.retention, test.version, test.fingerprint}
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, args)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("exact SQL=%s; native Go bindings=string,string,string,string,string,int64,[]byte; OIDs=%v; binary format=1; values omitted", query, oids)
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
					if err != nil {
						t.Fatal(err)
					}
					defer rollback(tx)
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
						"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, values, oids, formats, nil))
					encoded, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
					elapsed := time.Since(started)
					var plans []scimStandaloneMappingPlan
					if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
						t.Fatal("decode native application point plan", err)
					}
					plan := plans[0].Plan
					seen := make(map[string]bool)
					var inspect func(scimStandaloneMappingPlanNode)
					inspect = func(node scimStandaloneMappingPlanNode) {
						if node.Relation != "" {
							seen[node.Relation] = true
							maximum := 1.0
							if node.Relation == "user_anonymize_consumers" {
								maximum = 28
							}
							indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
							keyed := strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "cascade_id") && strings.Contains(node.IndexCond, "generation")
							if !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > maximum {
								t.Fatalf("application lookup exceeded its point/frozen-manifest scope: %s", encoded)
							}
							if node.Relation != "user_anonymize_consumers" && node.IndexName != node.Relation+"_pkey" {
								t.Fatalf("application or cascade lookup lost exact primary-key access: %s", encoded)
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plan)
					for _, relation := range []string{"user_anonymize_consumer_applications", "user_anonymize_consumers", "user_anonymize_cascades"} {
						if !seen[relation] {
							t.Fatalf("application point plan omitted %s: %s", relation, encoded)
						}
					}
					if plan.ActualRows*plan.ActualLoops != float64(test.want) || plan.SharedHits+plan.SharedReads > 128 {
						t.Fatalf("application lookup result or bounded shared-buffer work changed: %s", encoded)
					}
					rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, query, values, oids, formats, nil))
					result, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AppliedUserAnonymizeSession, error) {
						var out AppliedUserAnonymizeSession
						var digest []byte
						var version int64
						err := row.Scan(&digest, &version, &out.AppliedAt)
						if len(digest) != 32 || version != 1 || !postgresExactTime(out.AppliedAt) {
							return out, fmt.Errorf("invalid synthetic retained application projection")
						}
						copy(out.AcknowledgementDigest[:], digest)
						out.EvidenceKeyVersion = uint32(version)
						return out, err
					})
					if err != nil || len(result) != test.want {
						t.Fatal("application lookup escaped its original scope", len(result), err)
					}
					if test.want == 1 && result[0].AcknowledgementDigest != sha256.Sum256([]byte(fmt.Sprintf("%s%d", digestPrefix, test.ordinal))) {
						t.Fatal("application lookup returned another retained receipt digest")
					}
					if sample > 0 {
						t.Logf("warm_sample=%d returned=%d server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g", sample, len(result), plans[0].ExecutionTime, elapsed, plan.SharedHits, plan.SharedReads)
					}
				}()
			}
		})
	}
	for _, owner := range []struct {
		name, consumer, query string
	}{
		{"new-insert-existing-consumer", "identity/session", insertUserAnonymizeSessionApplicationSQL},
		{"cache-new-insert-existing-consumer", "identity/session/valkey", insertUserAnonymizeSessionCacheApplicationSQL},
		{"locale-new-insert-existing-consumer", "identity/i18n", insertUserAnonymizeLocaleApplicationSQL},
	} {
		t.Run(owner.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollback(tx)
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'; SAVEPOINT application_insert_trial`); err != nil {
				t.Fatal(err)
			}
			args := []any{"application-plan-b", fmt.Sprintf("%021dA", 6000), "1", bytes.Repeat([]byte{0x6E}, 32), int64(2)}
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, args)
			if err != nil {
				t.Fatal(err)
			}
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
				"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+owner.query, values, oids, formats, nil))
			encoded, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 || plans[0].Plan.ActualRows != 1 || plans[0].Plan.ActualLoops != 1 || plans[0].Plan.SharedHits+plans[0].Plan.SharedReads > 128 {
				t.Fatal("new native application INSERT was not a bounded one-row result", err, string(encoded))
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT application_insert_trial`); err != nil {
				t.Fatal("restore uninserted native FK parent before actual INSERT", err)
			}
			started := time.Now()
			rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, owner.query, values, oids, formats, nil))
			appliedAt, err := pgx.CollectOneRow(rows, pgx.RowTo[time.Time])
			elapsed := time.Since(started)
			if err != nil || !postgresExactTime(appliedAt) {
				t.Fatal("actual new INSERT did not return its retained application instant", err)
			}
			var exact bool
			if err := tx.QueryRow(ctx, `SELECT acknowledgement_digest=$4 AND evidence_key_version=$5 AND applied_at=$6
 FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric
 AND consumer_id=$7`, append(args, appliedAt, owner.consumer)...).Scan(&exact); err != nil || !exact {
				t.Fatal("actual INSERT did not retain the exact synthetic application", err)
			}
			t.Logf("exact INSERT SQL=%s; native Go bindings=string,string,string,[]byte,int64 OIDs=%v binary format=1; EXPLAIN server_ms=%g root_shared_hit=%g root_shared_read=%g; actual INSERT client=%s; rollback-isolated transaction", owner.query, oids, plans[0].ExecutionTime, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads, elapsed)
		})
	}
	t.Run("pending-status", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollback(tx)
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s';
 UPDATE identity.users u SET status='suspended',privacy_disposition='anonymization-pending',
 version=2,authority_version=2,privacy_epoch=p.epoch
 FROM (VALUES ('application-plan-a','subject',2),('application-plan-b','subject',6000),
 ('application-plan-b','neighbor',6001)) p(tenant_id,user_id,epoch)
 WHERE (u.tenant_id,u.user_id)=(p.tenant_id,p.user_id);
 ANALYZE identity.users`); err != nil {
			t.Fatal("align rollback-isolated current users with synthetic pending cascades", err)
		}
		var userColumns, userIndexes string
		var users int
		if err := tx.QueryRow(ctx, `SELECT
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name='users'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename='users'),
 (SELECT count(*) FROM identity.users)`).Scan(&userColumns, &userIndexes, &users); err != nil || users != 4 {
			t.Fatal("unexpected pending-status current-user fixture", users, err)
		}
		var frozen []struct {
			ConsumerID string `json:"consumer_id"`
		}
		if err := json.Unmarshal([]byte(manifest), &frozen); err != nil || len(frozen) != 28 {
			t.Fatal("decode pending-status frozen ordering", err)
		}
		t.Logf("pending-status exact SQL=%s; native Go bindings=string,string,string,[]byte,string,string,string,string,bool,string,int32; users=%d user_columns=%s user_indexes=%s; reused cascades=%d full_manifest_consumers=%d applications=%d dense_tenant_cascades=5940 sparse_tenant_cascades=60 frozen_manifest_size=28 limit=29", userAnonymizePendingStatusSQL, users, userColumns, userIndexes, cascades, consumers, applications)
		t.Log("New pending-status statement, no predecessor. Default planner and native binary parameter encodings; one discarded warmup and three warm serial EXPLAIN plus actual-query samples. Exact-key cascade/consumer/application work and ordinal result ordering are checked; a sort may cover only the 28-row frozen manifest. Four current users permit a bounded small-relation scan, not evidence for a large users table. Fixture alignment is rollback-isolated and does not establish authentic admission or acknowledgements. Setup/acquisition excluded; actual-query client time includes row transfer/decoding. This measures only the incremental status read, not Recover authorization, complete Status latency, cold cache, contention, production throughput or terminal closure.")
		for _, test := range []struct {
			name, tenant, user, generation, epoch string
			cascade, want, wantApplied            int
		}{
			{"dense-hit", "application-plan-a", "subject", "1", "2", 1, 28, 3},
			{"sparse-hit", "application-plan-b", "subject", "1", "6000", 5999, 28, 3},
			{"sparse-without-applications", "application-plan-b", "neighbor", "1", "6001", 6000, 28, 0},
			{"absent-cascade", "application-plan-a", "subject", "1", "7001", 7000, 0, 0},
			{"other-tenant", "application-plan-b", "subject", "1", "2", 1, 0, 0},
			{"other-user", "application-plan-a", "neighbor", "1", "2", 1, 0, 0},
			{"other-generation", "application-plan-a", "subject", "2", "2", 1, 0, 0},
		} {
			t.Run(test.name, func(t *testing.T) {
				command, err := hex.DecodeString(fmt.Sprintf("%032x", test.cascade))
				if err != nil {
					t.Fatal(err)
				}
				args := []any{test.tenant, fmt.Sprintf("%021dA", test.cascade), test.generation, command,
					test.user, "2", "2", test.epoch, false, "1", int32(29)}
				codecs := pgtype.NewMap()
				values, oids, formats, err := encodeWorkParameters(codecs, args)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("native parameter OIDs=%v binary format=1; synthetic values omitted", oids)
				for sample := range 4 {
					rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
						"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePendingStatusSQL, values, oids, formats, nil))
					encoded, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
					var plans []scimStandaloneMappingPlan
					if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
						t.Fatal("decode pending-status plan", err)
					}
					seen := make(map[string]bool)
					var inspect func(scimStandaloneMappingPlanNode)
					inspect = func(node scimStandaloneMappingPlanNode) {
						if node.NodeType == "Sort" && node.ActualRows*node.ActualLoops > 28 {
							t.Fatalf("pending-status ordering escaped the frozen manifest: %s", encoded)
						}
						if node.Relation != "" {
							seen[node.Relation] = true
							indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
							keyed := strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "cascade_id") && strings.Contains(node.IndexCond, "generation")
							maximum := 28.0
							switch node.Relation {
							case "user_anonymize_cascades":
								maximum = 1
								keyed = keyed || strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "operation") && strings.Contains(node.IndexCond, "command_key")
								exactPrivacyEpochKey := node.IndexName == "user_anonymize_cascades_tenant_id_user_id_privacy_epoch_key" &&
									strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "user_id") && strings.Contains(node.IndexCond, "privacy_epoch")
								keyed = keyed || exactPrivacyEpochKey
							case "users":
								maximum = float64(users)
								keyed = strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "user_id")
								if node.NodeType == "Seq Scan" {
									indexed, keyed = true, true
								}
							}
							if !indexed || !keyed || node.ActualLoops > 28 || (node.ActualRows+node.Removed)*node.ActualLoops > maximum {
								t.Fatalf("pending-status lookup exceeded bounded point/manifest work: %s", encoded)
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plans[0].Plan)
					for _, relation := range []string{"users", "user_anonymize_cascades", "user_anonymize_consumers", "user_anonymize_consumer_applications"} {
						if !seen[relation] {
							t.Fatalf("pending-status plan omitted %s: %s", relation, encoded)
						}
					}
					if plans[0].Plan.ActualRows*plans[0].Plan.ActualLoops != float64(test.want) {
						t.Fatalf("pending-status plan returned the wrong bounded row count: %s", encoded)
					}
					started := time.Now()
					rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, userAnonymizePendingStatusSQL, values, oids, formats, nil))
					result, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]any, error) { return row.Values() })
					elapsed := time.Since(started)
					if err != nil || len(result) != test.want {
						t.Fatal("pending-status read escaped its original scope", len(result), err)
					}
					applied := 0
					for ordinal, row := range result {
						if len(row) != 16 || row[9] != int16(ordinal) || row[10] != frozen[ordinal].ConsumerID {
							t.Fatal("pending-status read changed exact frozen key ordering")
						}
						if row[13] != nil {
							applied++
						}
					}
					if applied != test.wantApplied {
						t.Fatal("pending-status read lost recorded/absent owner projections", applied)
					}
					if sample == 1 {
						t.Logf("normal-planner populated pending-status plan=%s", encoded)
					}
					if sample > 0 {
						t.Logf("warm_sample=%d returned=%d applied=%d server_ms=%g actual_query_client=%s root_shared_hit=%g root_shared_read=%g", sample, len(result), applied, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
					}
				}
			})
		}
	})
}

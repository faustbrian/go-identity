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

func TestUserAnonymizeSignupInputQueriesAtScale(t *testing.T) {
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

	contracts := testUserAnonymizeContracts()
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	// This corpus models checked storage widths and per-tenant selectivity.
	// Opaque input/proof/plan bytes are not cryptographic or native recovery proof.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 SELECT CASE WHEN g<=3960 THEN 'signup-input-dense' ELSE 'signup-input-sparse' END,
 'user-'||g::text,'suspended',2,2,2,'anonymization-pending' FROM generate_series(1,4000) g;
 WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(prefix||lpad(to_hex(g),30,'0'),'hex'),
 CASE WHEN g<=3960 THEN 'signup-input-dense' ELSE 'signup-input-sparse' END,
 purpose,decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,4000) g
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
 SELECT CASE WHEN g<=3960 THEN 'signup-input-dense' ELSE 'signup-input-sparse' END,'identity.password.signup',
 decode('01'||lpad(to_hex(g),30,'0'),'hex'),'user-'||g::text,'identifier-'||g::text,'credential-'||g::text
 FROM generate_series(1,4000) g;
 INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 VALUES('signup-input-plan-v1',decode(repeat('04',32),'hex'));
 INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,
 safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT 'signup-input-plan-v1',CASE WHEN g<=3960 THEN 'signup-input-dense' ELSE 'signup-input-sparse' END,
 'signup-ingress','service-account','POST','identity.password.signup',decode(lpad(to_hex(g),64,'0'),'hex'),
 decode('01'||lpad(to_hex(g),30,'0'),'hex'),decode(repeat('05',32),'hex'),1,decode('a0','hex'),$1,
 decode(repeat('6a',256),'hex') FROM generate_series(1,4000) g;
 INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
 SELECT CASE WHEN g<=3960 THEN 'signup-input-dense' ELSE 'signup-input-sparse' END,lpad(g::text,21,'0')||'A',1,
 'user-'||g::text,decode('02'||lpad(to_hex(g),30,'0'),'hex'),'identity.user.anonymize',
 'identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,
 'signup-input-event-'||g::text,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM generate_series(1,4000) g;
 INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',
 (m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c
 CROSS JOIN jsonb_array_elements($2::text::jsonb) WITH ORDINALITY AS m(entry,ordinality);
 ANALYZE identity.users; ANALYZE identity.commands; ANALYZE identity.registration_bindings;
 ANALYZE identity.request_key_namespaces; ANALYZE identity.request_key_mappings;
 ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers;`,
		pgx.QueryExecModeSimpleProtocol, signupInputPreparationIdentity[:], manifest); err != nil {
		t.Fatal("populate checked original signup input and frozen admission corpus", err)
	}
	key := func(prefix byte, ordinal uint64) []byte {
		raw := make([]byte, 16)
		raw[0] = prefix
		binary.BigEndian.PutUint64(raw[8:], ordinal)
		return raw
	}
	for _, ordinal := range []uint64{1, 3999} {
		command, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(key(2, ordinal)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.user_anonymize_cascades SET trigger_event_id=$2
 WHERE command_key=$1`, key(2, ordinal), lifecycleEventID(command, 0)); err != nil {
			t.Fatal("bind eligible samples to their exact native admission event", err)
		}
	}
	var engine, columns, indexes string
	var mappings, registrations, commands, consumers int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN
 ('request_key_mappings','request_key_namespaces','commands','identity_command_id_claims','registration_bindings','user_anonymize_cascades','user_anonymize_consumers')),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN
 ('request_key_mappings','request_key_namespaces','commands','identity_command_id_claims','registration_bindings','user_anonymize_cascades','user_anonymize_consumers')),
 (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.registration_bindings),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.user_anonymize_consumers)`).Scan(
		&engine, &columns, &indexes, &mappings, &registrations, &commands, &consumers); err != nil ||
		mappings != 4000 || registrations != 4000 || commands != 8000 || consumers != 4000*len(identity.UserAnonymizeConsumers()) {
		t.Fatal("unexpected signup input query corpus", mappings, registrations, commands, consumers, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s mappings=%d registrations=%d commands=%d full_manifest_consumers=%d dense=3960 sparse=40 opaque_input_bytes=256 opaque_proof_bytes=128", engine, columns, indexes, mappings, registrations, commands, consumers)
	t.Log("New statements, no predecessor. Native Go binary bindings/OIDs, unforced planner, one discarded warmup and three warm direct executions per case. EXPLAIN timings are separate. Guarded updates run under real admission locks and roll back; retained-proof reads observe only that transaction. Root shared buffers are inclusive; trigger-internal plans are not expanded. Setup/pool acquisition excluded. No crypto, full operation latency, commit/durability, cold-cache, concurrency or production-throughput claim.")

	rollback := func(tx pgx.Tx) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if err := tx.Rollback(cleanup); err != nil {
			t.Error("rollback isolated signup input query sample", err)
		}
	}
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
			rollback(tx)
			t.Fatal(err)
		}
		return tx
	}
	codecs := pgtype.NewMap()
	encode := func(t *testing.T, sql, types string, args []any) signupInputPlanParameters {
		t.Helper()
		values, oids, formats, err := encodeWorkParameters(codecs, args)
		if err != nil {
			t.Fatal("encode native signup input parameters", err)
		}
		t.Logf("SQL=%s Go bindings=%s OIDs=%v binary_format=1", sql, types, oids)
		return signupInputPlanParameters{values, oids, formats}
	}
	explain := func(t *testing.T, tx pgx.Tx, sql string, parameters signupInputPlanParameters, mode string) (scimStandaloneMappingPlan, time.Duration) {
		t.Helper()
		started := time.Now()
		rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
			"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, parameters.values, parameters.oids, parameters.formats, nil))
		wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
		elapsed := time.Since(started)
		var plans []scimStandaloneMappingPlan
		if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
			t.Fatal("decode exact signup input point plan", err)
		}
		assertSignupInputPointPlan(t, plans[0].Plan, mode)
		return plans[0], elapsed
	}
	proof := bytes.Repeat([]byte{0x7a}, 128)
	proofArgs := func(tenant string, id []byte) []any {
		return []any{id, "signup-input-plan-v1", tenant, "signup-ingress", "service-account", signupOutputPurpose,
			[]byte{0xa0}, bytes.Repeat([]byte{1}, 32), int64(1), []byte{0xa0}, []byte{0xa0}}
	}
	readProof := func(t *testing.T, tx pgx.Tx, parameters signupInputPlanParameters, want int, disposed bool, marker []byte) time.Duration {
		t.Helper()
		started := time.Now()
		rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, querySignupInputDispositionSQL,
			parameters.values, parameters.oids, parameters.formats, nil))
		selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (bool, error) {
			var e signupInputDispositionEvidence
			if err := row.Scan(&e.safe, &e.digest, &e.keyVersion, &e.preparation, &e.namespace, &e.ciphertext, &e.marker, &e.admitted, &e.proof); err != nil {
				return false, err
			}
			valid := e.ciphertext != disposed && e.admitted == disposed && e.keyVersion == 1 && len(e.digest) == 32 &&
				bytes.Equal(e.preparation, signupInputPreparationIdentity[:]) && len(e.safe) == 1 && len(e.namespace) == 32
			if disposed {
				valid = valid && bytes.Equal(e.marker, marker) && bytes.Equal(e.proof, proof)
			} else {
				valid = valid && e.marker == nil && e.proof == nil
			}
			return valid, nil
		})
		elapsed := time.Since(started)
		if err != nil || len(selected) != want || want == 1 && !selected[0] {
			t.Fatal("exact disposition query returned inconsistent original input/proof custody", err)
		}
		return elapsed
	}
	for _, variant := range []struct {
		name, tenant, user string
		ordinal            uint64
		want               int
	}{
		{"dense-intact", "signup-input-dense", "user-1", 1, 1},
		{"sparse-intact", "signup-input-sparse", "user-3999", 3999, 1},
		{"missing", "signup-input-dense", "missing", 5000, 0},
		{"foreign-tenant", "signup-input-sparse", "user-1", 1, 0},
	} {
		t.Run(variant.name, func(t *testing.T) {
			id := key(1, variant.ordinal)
			locked := encode(t, lockUserAnonymizeSignupInputSQL, "string,string", []any{variant.tenant, variant.user})
			recovered := encode(t, querySignupInputDispositionSQL, "[]byte,string,string,string,string,string,[]byte,[]byte,int64,[]byte,[]byte", proofArgs(variant.tenant, id))
			for sample := range 4 {
				func() {
					tx := begin(t)
					defer rollback(tx)
					plan, explainElapsed := explain(t, tx, lockUserAnonymizeSignupInputSQL, locked, "lock")
					if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(variant.want) {
						t.Fatal("locked signup input query selected another subject or tenant")
					}
					started := time.Now()
					rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, lockUserAnonymizeSignupInputSQL,
						locked.values, locked.oids, locked.formats, nil))
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (bool, error) {
						var actual, preparation, input, marker, digest, safe []byte
						var committed, retained bool
						var namespace, actor, kind string
						var version int64
						if err := row.Scan(&actual, &committed, &preparation, &input, &marker, &retained, &namespace, &actor, &kind, &digest, &version, &safe); err != nil {
							return false, err
						}
						return bytes.Equal(actual, id) && committed && bytes.Equal(preparation, signupInputPreparationIdentity[:]) &&
							len(input) == 256 && marker == nil && !retained && namespace == "signup-input-plan-v1" &&
							actor == "signup-ingress" && kind == "service-account" && len(digest) == 32 && version == 1 && len(safe) == 1, nil
					})
					queryElapsed := time.Since(started)
					if err != nil || len(selected) != variant.want || variant.want == 1 && !selected[0] {
						t.Fatal("locked original signup input custody changed", err)
					}
					recoveryPlan, recoveryExplain := explain(t, tx, querySignupInputDispositionSQL, recovered, "proof")
					if recoveryPlan.Plan.ActualRows*recoveryPlan.Plan.ActualLoops != float64(variant.want) {
						t.Fatal("disposition query selected another original command or tenant")
					}
					recoveryElapsed := readProof(t, tx, recovered, variant.want, false, nil)
					if sample > 0 {
						t.Logf("warm_sample=%d matched=%d lock_server_ms=%g lock_explain=%s lock_direct=%s lock_shared_hit=%g lock_shared_read=%g proof_server_ms=%g proof_explain=%s proof_direct=%s proof_shared_hit=%g proof_shared_read=%g", sample, variant.want, plan.ExecutionTime, explainElapsed, queryElapsed, plan.Plan.SharedHits, plan.Plan.SharedReads, recoveryPlan.ExecutionTime, recoveryExplain, recoveryElapsed, recoveryPlan.Plan.SharedHits, recoveryPlan.Plan.SharedReads)
					}
				}()
			}
		})
	}
	for _, variant := range []struct {
		name, tenant, user string
		ordinal            uint64
		want               int64
	}{
		{"dense-eligible", "signup-input-dense", "user-1", 1, 1},
		{"sparse-eligible", "signup-input-sparse", "user-3999", 3999, 1},
		{"missing-update", "signup-input-dense", "user-1", 5000, 0},
		{"foreign-tenant-update", "signup-input-sparse", "user-3999", 1, 0},
	} {
		t.Run(variant.name, func(t *testing.T) {
			id := key(1, variant.ordinal)
			admissionOrdinal := variant.ordinal
			if variant.want == 0 {
				admissionOrdinal = 1
				if variant.tenant == "signup-input-sparse" {
					admissionOrdinal = 3999
				}
			}
			marker := key(2, admissionOrdinal)
			updated := encode(t, eraseUserAnonymizeSignupInputSQL, "string,[]byte,[]byte,[]byte", []any{variant.tenant, id, marker, proof})
			recovered := encode(t, querySignupInputDispositionSQL, "[]byte,string,string,string,string,string,[]byte,[]byte,int64,[]byte,[]byte", proofArgs(variant.tenant, id))
			for sample := range 4 {
				func() {
					tx := begin(t)
					defer rollback(tx)
					admitted, err := LockUserAnonymizeConsumerAdmission(ctx, tx, UserAnonymizeCascadeScope{
						TenantID: identity.TenantID(variant.tenant), UserID: identity.UserID(variant.user),
						CascadeID: identity.CascadeID(fmt.Sprintf("%021dA", admissionOrdinal)), Generation: 1,
					}, UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7})
					if err != nil || admitted.Held || string(admitted.CommandID) != base64.RawURLEncoding.EncodeToString(marker) {
						t.Fatal("lock exact native admission before guarded signup input update", err)
					}
					if _, err := tx.Exec(ctx, `SAVEPOINT signup_input_trial`); err != nil {
						t.Fatal(err)
					}
					plan, explainElapsed := explain(t, tx, eraseUserAnonymizeSignupInputSQL, updated, "update")
					if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT signup_input_trial`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					tag, err := tx.Conn().PgConn().ExecParams(ctx, eraseUserAnonymizeSignupInputSQL,
						updated.values, updated.oids, updated.formats, nil).Close()
					queryElapsed := time.Since(started)
					if err != nil || tag.RowsAffected() != variant.want {
						t.Fatal("guarded signup input update changed another original mapping", tag.RowsAffected(), err)
					}
					recoveryPlan, recoveryExplain := explain(t, tx, querySignupInputDispositionSQL, recovered, "proof")
					if recoveryPlan.Plan.ActualRows*recoveryPlan.Plan.ActualLoops != float64(variant.want) {
						t.Fatal("post-update proof read selected another original command")
					}
					recoveryElapsed := readProof(t, tx, recovered, int(variant.want), variant.want == 1, marker)
					if sample > 0 {
						t.Logf("warm_sample=%d changed=%d update_server_ms=%g update_explain=%s update_direct=%s update_shared_hit=%g update_shared_read=%g retained_proof_server_ms=%g retained_proof_explain=%s retained_proof_direct=%s retained_proof_shared_hit=%g retained_proof_shared_read=%g", sample, variant.want, plan.ExecutionTime, explainElapsed, queryElapsed, plan.Plan.SharedHits, plan.Plan.SharedReads, recoveryPlan.ExecutionTime, recoveryExplain, recoveryElapsed, recoveryPlan.Plan.SharedHits, recoveryPlan.Plan.SharedReads)
					}
				}()
			}
		})
	}
	var retained, erased, proofs int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER(WHERE request_preparation_ciphertext IS NOT NULL),
 count(*) FILTER(WHERE request_preparation_erased_by IS NOT NULL),count(*) FILTER(WHERE signup_input_recovery_ciphertext IS NOT NULL)
 FROM identity.request_key_mappings`).Scan(&retained, &erased, &proofs); err != nil || retained != 4000 || erased != 0 || proofs != 0 {
		t.Fatal("rollback-isolated samples changed retained original fixture input", retained, erased, proofs, err)
	}
}

type signupInputPlanParameters struct {
	values  [][]byte
	oids    []uint32
	formats []int16
}

func assertSignupInputPointPlan(t *testing.T, root scimStandaloneMappingPlanNode, mode string) {
	t.Helper()
	seen := make(map[string]bool)
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			seen[node.Relation] = true
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			keyed := node.IndexName != "" && node.IndexCond != ""
			switch node.Relation {
			case "request_key_mappings", "identity_command_id_claims":
				keyed = keyed && strings.Contains(node.IndexCond, "command_id")
			case "registration_bindings":
				keyed = keyed && strings.Contains(node.IndexCond, "tenant_id") &&
					(strings.Contains(node.IndexCond, "user_id") || strings.Contains(node.IndexCond, "command_id"))
			case "commands":
				keyed = keyed && strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "purpose") && strings.Contains(node.IndexCond, "command_id")
			case "user_anonymize_cascades":
				keyed = keyed && strings.Contains(node.IndexCond, "tenant_id") &&
					(strings.Contains(node.IndexCond, "user_id") || strings.Contains(node.IndexCond, "command_key"))
			case "user_anonymize_consumers":
				keyed = keyed && strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "cascade_id") && strings.Contains(node.IndexCond, "consumer_id")
			case "request_key_namespaces":
				// The corpus deliberately has one shared deployment namespace.
				// Its one-row scan is bounded work, not a forced-plan failure.
				indexed = indexed || node.NodeType == "Seq Scan"
				keyed = keyed || node.NodeType == "Seq Scan"
			default:
				t.Errorf("unexpected visible signup input query relation %s", node.Relation)
			}
			if !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("signup input query escaped point bounds: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !seen["request_key_mappings"] || mode == "lock" && (!seen["commands"] || !seen["registration_bindings"]) ||
		mode == "proof" && (!seen["commands"] || !seen["identity_command_id_claims"] || !seen["request_key_namespaces"]) ||
		root.SharedHits+root.SharedReads > 256 {
		t.Error("signup input query lost a required point probe or exceeded 256 inclusive root shared-buffer accesses")
	}
}

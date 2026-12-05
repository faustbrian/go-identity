//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func verifyAnonymizedExportPlans(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	// This is shape-only data for the exact locking query, not valid command
	// authority. The parent supplies the analyzed 20,512 real-schema jobs.
	const cohort = `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(n),32,'0'),'hex'),'tenant-hot','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM generate_series(1,2000) n RETURNING command_id,tenant_id,purpose
), commands AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claims
 RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,lpad(n,22,'C'),1,'user-'||n,command_id,purpose,'identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),
 1,2,1,2,513,514,false,1,1,lpad(n,64,'d'),'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM commands CROSS JOIN LATERAL (SELECT (('x'||right(encode(command_id,'hex'),8))::bit(32)::int)::text AS n) numbered;
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,n,CASE WHEN n=0 THEN 'identity/session' ELSE 'example/owner-'||n END,
 1,decode(repeat('03',32),'hex') FROM identity.user_anonymize_cascades CROSS JOIN generate_series(0,27) n;
ANALYZE identity.user_anonymize_cascades;
ANALYZE identity.user_anonymize_consumers;
ANALYZE identity.commands;`
	if _, err := conn.Exec(ctx, cohort); err != nil {
		t.Fatal("seed indexed cascade corpus", err)
	}
	for _, tc := range []struct {
		name, query, index string
		args               []any
		want               int
	}{
		{"exact cascade", lockAnonymizedExportCutSQL, "user_anonymize_cascades_pkey", []any{"tenant-hot", strings.Repeat("C", 21) + "1", "1"}, 1},
		{"other generation", lockAnonymizedExportCutSQL, "user_anonymize_cascades_pkey", []any{"tenant-hot", strings.Repeat("C", 21) + "1", "2"}, 0},
		{"exact consumer", lockUserAnonymizeConsumerSQL, "user_anonymize_consumers_pkey", []any{"tenant-hot", strings.Repeat("C", 21) + "1", "1", "identity/session", "1"}, 1},
		{"missing consumer", lockUserAnonymizeConsumerSQL, "user_anonymize_consumers_pkey", []any{"tenant-hot", strings.Repeat("C", 21) + "1", "1", "identity/email", "1"}, 0},
		{"different retention revision", lockUserAnonymizeConsumerSQL, "user_anonymize_consumers_pkey", []any{"tenant-hot", strings.Repeat("C", 21) + "1", "1", "identity/session", "2"}, 0},
		{"dense history", readAnonymizedExportPageSQL, "privacy_export_jobs_tenant_id_user_id_privacy_epoch_key", []any{"tenant-hot", "user-1", "0", "514", 9}, 9},
		{"dense later cursor", readAnonymizedExportPageSQL, "privacy_export_jobs_tenant_id_user_id_privacy_epoch_key", []any{"tenant-hot", "user-1", "512", "514", 9}, 1},
		{"sparse history", readAnonymizedExportPageSQL, "privacy_export_jobs_tenant_id_user_id_privacy_epoch_key", []any{"tenant-1", "user-16001", "0", "514", 9}, 1},
		{"empty history", readAnonymizedExportPageSQL, "privacy_export_jobs_tenant_id_user_id_privacy_epoch_key", []any{"other-tenant", "user-1", "0", "514", 9}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probePrivacyWorkerSealStatement(t, ctx, conn, tc.query, tc.args, tc.want)
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal("begin bounded plan", err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+tc.query, tc.args...)
			if err != nil {
				t.Fatal("execute native plan", err)
			}
			lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
			plan := strings.Join(lines, "\n")
			if err != nil || !strings.Contains(plan, tc.index) || !strings.Contains(plan, "Index Cond:") || strings.Contains(plan, "Seq Scan") || strings.Contains(plan, "Sort") {
				t.Fatal("anonymization batch lost its indexed access path", plan, err)
			}
			t.Log(plan)
		})
	}
}

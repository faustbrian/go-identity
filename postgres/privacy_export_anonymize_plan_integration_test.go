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
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims
 RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,lpad(n,22,'C'),1,'user-'||n,command_id,purpose,'identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),
 1,2,1,2,513,514,false,1,1,lpad(n,64,'d'),'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM commands CROSS JOIN LATERAL (SELECT (('x'||right(encode(command_id,'hex'),8))::bit(32)::int)::text AS n) numbered;
ANALYZE identity.user_anonymize_cascades;`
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

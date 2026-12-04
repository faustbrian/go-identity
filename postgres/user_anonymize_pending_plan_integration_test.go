//go:build integration

package postgres

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizePendingPopulatedAccessPath(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: base, Version: 12}
	fence := UserAnonymizeFenceMigrationSource{Base: credentials, Version: 13, ValidationVersion: 14}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 15})
	snapshot, err := freezeUserAnonymizeConsumers(testUserAnonymizeContracts())
	if err != nil {
		t.Fatal(err)
	}
	spec := anonymizationProofIntent()
	spec.ExpectedUserVersion, spec.ExpectedAuthorityVersion, spec.ExpectedPrivacyEpoch, spec.ExpectedLegalHoldVersion = 1, 1, 1, 1
	spec.ConsumerManifestSHA256, err = UserAnonymizeConsumerManifestDigest(testUserAnonymizeContracts())
	if err != nil {
		t.Fatal(err)
	}
	const history = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=24000 THEN 'dense-tenant' ELSE 'tenant-'||(n%8)::text END,
        'user-'||n::text,'active',1 FROM generate_series(1,32000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(n),32,'0'),'hex'),'dense-tenant','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM generate_series(1,1200) n;
INSERT INTO identity.commands(tenant_id,purpose,command_id) SELECT tenant_id,purpose,command_id FROM identity.identity_command_id_claims;
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
  before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
  legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT 'dense-tenant',lpad(n::text,22,'A'),1,'user-'||n::text,decode(lpad(to_hex(n),32,'0'),'hex'),
        'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('01',32),'hex'),
        1,2,1,2,1,2,false,1,1,'history-event-'||n,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM generate_series(1,1200) n;
ANALYZE identity.users; ANALYZE identity.commands; ANALYZE identity.user_anonymize_cascades;`
	if _, err := pool.Raw().Exec(ctx, history); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT p.tenant_id,p.cascade_id,p.generation,c.ordinality-1,c.entry->>'consumer_id',
 (c.entry->>'contract_version')::bigint,decode(c.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades p CROSS JOIN jsonb_array_elements($1::text::jsonb) WITH ORDINALITY AS c(entry,ordinality)`, snapshot); err != nil {
		t.Fatal(err)
	}
	var server string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version')`).Scan(&server); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; 32,000 users, 1,200 existing commands/cascades and 33,600 consumers; local skew, no production traffic", server)
	for _, variant := range []struct {
		name, tenant, target string
		stale                bool
		rows                 int64
	}{
		{"dense", "dense-tenant", "user-24000", false, 1},
		{"sparse", "tenant-0", "user-32000", false, 1},
		{"stale", "dense-tenant", "user-24000", true, 0},
		{"absent", "dense-tenant", "user-absent", false, 0},
	} {
		t.Run(variant.name, func(t *testing.T) {
			candidate := spec
			candidate.Binding.TenantID, candidate.Binding.UserID = identity.TenantID(variant.tenant), identity.UserID(variant.target)
			if variant.stale {
				candidate.ExpectedPrivacyEpoch++
			}
			key, err := base64.RawURLEncoding.DecodeString(string(candidate.Binding.CommandID))
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Microsecond)
			args := userAnonymizePendingParameters(candidate, key, "AgICAgICAgICAgICAgICAg", "plan-event", now, now.Add(time.Hour), snapshot)
			params, err := workParameters(insertUserAnonymizePendingSQL, args)
			if err != nil {
				t.Fatal(err)
			}
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, params)
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				seedPendingAnonymizeCommand(t, ctx, tx, candidate.Binding)
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SAVEPOINT trial`); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				conn := tx.Conn().PgConn()
				lines, err := pgx.CollectRows(pgx.RowsFromResultReader(codecs, conn.ExecParams(ctx,
					"EXPLAIN (ANALYZE, BUFFERS) "+insertUserAnonymizePendingSQL, values, oids, formats, nil)), pgx.RowTo[string])
				if err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT trial`); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				start := time.Now()
				tag, execErr := conn.ExecParams(ctx, insertUserAnonymizePendingSQL, values, oids, formats, nil).Close()
				elapsed := time.Since(start)
				if err := tx.Rollback(ctx); err != nil || execErr != nil || tag.RowsAffected() != variant.rows {
					t.Fatalf("execute/rollback mismatch: rows=%d expected=%d: %v / %v", tag.RowsAffected(), variant.rows, execErr, err)
				}
				plan := strings.Join(lines, "\n")
				if !strings.Contains(plan, "users_pkey") || !strings.Contains(plan, "Index Cond:") || strings.Contains(plan, "Seq Scan on users") ||
					(variant.rows == 1 && !strings.Contains(plan, "rows=28.00 loops=1")) {
					t.Fatal("expected indexed point admission and bounded consumer expansion", plan)
				}
				t.Logf("types %v; rows=%d, driver elapsed=%s\n%s", oids, variant.rows, elapsed, plan)
			}
		})
	}
}

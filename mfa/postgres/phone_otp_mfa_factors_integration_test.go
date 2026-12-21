//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// Existing owned-cluster and coordinator fixtures exercise the actual private
// factor reader and its queries. This is storage/eligibility evidence, not SMS
// authentication, public phase invocation or continuation/session acceptance.
func TestPhoneOTPMFAFactorStorageAndPointQueriesPostgres(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPFactorUnmanagedHistory())
	if _, err := f.pool.Raw().Exec(f.ctx, phoneOTPMFAFactorSeedSQL); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT md5(
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,user_id)::text FROM identity_mfa.factor_authorities a)||
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,factor_id)::text FROM identity_mfa.totp_factors f))`).Scan(&digest); err != nil {
			t.Fatal("snapshot native factor rows", err)
		}
		return digest
	}
	before := snapshot()
	history, err := (PhoneOTPMFAConfirmedTOTPIndexMigrationSource{Base: userAnonymizeOTPFactorUnmanagedHistory(), Version: 15}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	stage := history[len(history)-1]
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(trustedDeviceRevokeStorageHistory{stage}, backend)
	if err != nil {
		t.Fatal(err)
	}
	buildStarted := time.Now()
	if result, err := runner.Up(f.ctx); err != nil || len(result.Records()) != 1 {
		t.Fatal("install native concurrent confirmed-factor index", err)
	}
	buildElapsed := time.Since(buildStarted)
	if result, err := runner.Up(f.ctx); err != nil || len(result.Records()) != 0 {
		t.Fatal("clean native replay recreated the confirmed-factor index", err)
	}
	if snapshot() != before {
		t.Fatal("index installation changed native authority or factor rows")
	}
	var valid, ready, nonunique bool
	var indexBytes, totalIndexBytes, tableBytes int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT indisvalid,indisready,NOT indisunique,
 pg_relation_size(indexrelid),pg_indexes_size(indrelid),pg_table_size(indrelid)
 FROM pg_index WHERE indexrelid='identity_mfa.mfa_confirmed_totp_by_user'::regclass`).Scan(&valid, &ready, &nonunique, &indexBytes, &totalIndexBytes, &tableBytes); err != nil || !valid || !ready || !nonunique {
		t.Fatal("native index is not valid, ready and nonunique", err)
	}
	t.Logf("concurrent build=%v index-bytes=%d all-retained-TOTP-index-bytes=%d TOTP-table-bytes=%d; initial fixture has no confirmed factors; no production growth estimate", buildElapsed, indexBytes, totalIndexBytes, tableBytes)
	var engine, columns, indexes string
	var total, dense int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY table_name,ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name IN('factor_authorities','totp_factors')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename IN('factor_authorities','totp_factors')),
 (SELECT count(*) FROM identity_mfa.totp_factors),(SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='user-a')`).Scan(&engine, &columns, &indexes, &total, &dense); err != nil || total != 3001 || dense != 2701 {
		t.Fatal("unexpected native factor distribution", total, dense, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; TOTP rows=%d dense-account=%d; synthetic retained history, no production latency claim", engine, columns, indexes, total, dense)
	for _, target := range []struct {
		name, tenant, user      string
		confirmed, empty, stale bool
	}{
		{"dense-confirmed", "tenant-a", "user-a", true, false, false},
		{"sparse-confirmed", "tenant-sparse", "reader-user-3000", true, false, false},
		{"no-confirmed", "tenant-a", "user-a", false, false, false},
		{"foreign-stored-factor", "tenant-a", "user-a", false, false, false},
		{"known-empty", "tenant-a", "user-a", false, true, false},
		{"stale-generation", "tenant-a", "user-a", true, false, true},
	} {
		t.Run(target.name, func(t *testing.T) {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET version=7,active_factors=1;
UPDATE identity_mfa.totp_factors SET state=3,encrypted_secret=NULL,confirmed_at=NULL WHERE tenant_id='tenant-a' AND user_id='user-a';
UPDATE identity_mfa.totp_factors SET state=1,encrypted_secret=decode('01','hex'),confirmed_at=NULL WHERE tenant_id='tenant-sparse';`); err != nil {
				t.Fatal(err)
			}
			if target.confirmed {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET state=2,encrypted_secret=decode('01','hex'),confirmed_at=created_at WHERE tenant_id=$1 AND user_id=$2 AND created_command_id=decode(md5($1||':'||$2||':identity.mfa.enable'),'hex')`, target.tenant, target.user); err != nil {
					t.Fatal(err)
				}
			}
			if target.name == "foreign-stored-factor" {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET state=2,confirmed_at=created_at WHERE tenant_id='tenant-sparse' AND user_id='reader-user-3000'`); err != nil {
					t.Fatal(err)
				}
			}
			if target.empty {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=0 WHERE tenant_id=$1 AND user_id=$2`, target.tenant, target.user); err != nil {
					t.Fatal(err)
				}
			}
			if target.stale {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET version=8 WHERE tenant_id=$1 AND user_id=$2`, target.tenant, target.user); err != nil {
					t.Fatal(err)
				}
			}
			coordinator, w, _ := emailOTPResetReaderWork(t, f.ctx, f.pool)
			b := identity.CommandBinding{TenantID: identity.TenantID(target.tenant)}
			scope := kernel.MFAContinuationPlan{UserID: identity.UserID(target.user), FactorVersion: 7}
			type executedQuery struct {
				sql  string
				args []any
			}
			var executed []executedQuery
			query := func(ctx context.Context, sql string, args ...any) (*kernel.WorkRows, error) {
				executed = append(executed, executedQuery{sql: sql, args: append([]any(nil), args...)})
				return w.Query(ctx, sql, args...)
			}
			started := time.Now()
			err := requirePhoneOTPMFAFactors(f.ctx, query, b, scope)
			elapsed := time.Since(started)
			want := target.confirmed && !target.stale
			if (err == nil) != want || err != nil && !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("native locked factor eligibility changed", err)
			}
			wantQueries := 2
			if target.empty || target.stale {
				wantQueries = 1
			}
			if len(executed) != wantQueries {
				t.Fatal("factor gate query amplification changed", len(executed), wantQueries)
			}
			_, _ = coordinator.Abort(w, identity.UnavailableError{})
			t.Logf("owning native factor gate queries=%d elapsed=%v", len(executed), elapsed)
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal(err)
			}
			for i, execution := range executed {
				values, oids, formats := privacyTOTPPlanBindings(t, execution.args...)
				if len(oids) != 2 || oids[0] != 25 || oids[1] != 25 {
					t.Fatal("actual Work arguments are not text/text", oids)
				}
				rows := 1
				if i == 1 && !want {
					rows = 0
				}
				t.Logf("captured actual Work SQL=%s Go arguments=(%T,%T) OIDs=%v", execution.sql, execution.args[0], execution.args[1], oids)
				for sample := 0; sample < 3; sample++ {
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), execution.sql, values, oids, formats, rows, 1, 1)
				}
			}
		})
	}
	var confirmed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pg_relation_size('identity_mfa.mfa_confirmed_totp_by_user'),
 (SELECT count(*) FROM identity_mfa.totp_factors WHERE state=2 AND confirmed_at IS NOT NULL AND encrypted_secret IS NOT NULL)`).Scan(&indexBytes, &confirmed); err != nil {
		t.Fatal(err)
	}
	t.Logf("retained partial-index-bytes=%d current-confirmed=%d after native pending/confirmed/revoked transitions", indexBytes, confirmed)
}

// Original factor ownership is registered by the native factor-reference
// trigger and cannot be changed later. Seed the hot account's history with
// that owner at insertion, retaining independent creation-command identities.
const phoneOTPMFAFactorSeedSQL = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=2700 THEN 'tenant-a' ELSE 'tenant-sparse' END,'reader-user-'||n,'active',1 FROM generate_series(1,3000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':'||purpose),'hex'),tenant_id,purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM identity.users CROSS JOIN (VALUES('identity.password.signup'),('identity.mfa.enable')) p(purpose);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':'||purpose),'hex'),tenant_id,purpose
 FROM identity.users CROSS JOIN (VALUES('identity.password.signup'),('identity.mfa.enable')) p(purpose);
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,0,decode(md5(tenant_id||':'||user_id||':identity.password.signup'),'hex'),'identity.password.signup' FROM identity.users;
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES('tenant-a','user-a','reader-email','email','reader@example.invalid',true,true,1,2,1,'2026-01-01T00:00:00Z');
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,CASE WHEN tenant_id='tenant-a' THEN 'user-a' ELSE user_id END,
 translate(rtrim(encode(decode(md5('totp:'||tenant_id||':'||user_id),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN tenant_id='tenant-a' THEN 3 ELSE 1 END,1,1,'SHA1',6,30,0,'Fixture',CASE WHEN tenant_id<>'tenant-a' THEN decode('01','hex') END,
 decode(md5(tenant_id||':'||user_id||':identity.mfa.enable'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z' FROM identity.users;
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5('otp:'||tenant_id||':'||user_id),'hex'),'base64'),'='),'+/','-_'),3,1,1,'email',
 decode(md5(tenant_id||':'||user_id||':identity.mfa.enable'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z' FROM identity.users;
ANALYZE identity_mfa.factor_authorities; ANALYZE identity_mfa.totp_factors; ANALYZE identity_mfa.otp_factors;`

//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Storage/query evidence uses the exact native migrations and typed SQL, not
// a public constructor for borrowed Work or a fabricated native invocation.
// Coordinator composition/rollback is independently covered in the kernel.
func TestUserAnonymizeFactorNativeStorageAndPointPlans(t *testing.T) {
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	source := OTPFactorMigrationSource{Base: FactorReferenceMigrationSource{Base: base, Version: 13}, Version: 14}
	fixture := newSSOOIDCJITFactorMigrationFixture(t, source)
	ctx, pool := fixture.ctx, fixture.pool
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'factor-user-'||n::text,'active',1 FROM generate_series(1,6000) n;
INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-foreign','factor-user-1','active',1),('tenant-hot','no-factor-root','active',1);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':factor-signup'),'hex'),tenant_id,'identity.password.signup',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'factor-user-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':factor-signup'),'hex'),tenant_id,'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'factor-user-%';
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,
 CASE WHEN user_id='factor-user-2' THEN 18446744073709551614::numeric
      WHEN user_id='factor-user-3' THEN 18446744073709551615::numeric ELSE 7 END,
 CASE WHEN user_id='factor-user-1' THEN 0 WHEN user_id='factor-user-2' THEN 64 ELSE 1 END,
 decode(md5(tenant_id||':'||user_id||':factor-signup'),'hex'),'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'factor-user-%';
ANALYZE identity_mfa.factor_authorities;`
	if _, err := pool.Raw().Exec(ctx, cohort); err != nil {
		t.Fatal("seed native indexed factor-authority distribution", err)
	}
	var engine, columns, indexes string
	var roots, hot int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position)
  FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='factor_authorities'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename='factor_authorities'),
 (SELECT count(*) FROM identity_mfa.factor_authorities),
 (SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-hot')`).Scan(&engine, &columns, &indexes, &roots, &hot); err != nil || roots != 6001 || hot != 4800 {
		t.Fatal("native query context omitted the tenant skew or root volume", err, roots, hot)
	}
	t.Logf("engine=%s columns=%s indexes=%s roots=%d hot-tenant=%d; insert-only fixture, no production churn/latency claim", engine, columns, indexes, roots, hot)
	for _, target := range []struct {
		name, tenant, user, version string
		active                      int32
		present, exhausted          bool
	}{
		{"known empty", "tenant-hot", "factor-user-1", "7", 0, true, false},
		{"last advance", "tenant-hot", "factor-user-2", "18446744073709551614", 64, true, false},
		{"exhausted", "tenant-hot", "factor-user-3", "18446744073709551615", 1, true, true},
		{"sparse tenant", "tenant-1", "factor-user-4801", "7", 1, true, false},
		{"foreign tenant", "tenant-foreign", "factor-user-1", "7", 0, true, false},
		{"no root", "tenant-hot", "no-factor-root", "", 0, false, false},
		{"no tenant match", "tenant-absent", "factor-user-1", "", 0, false, false},
	} {
		t.Run(target.name, func(t *testing.T) {
			readValues, readOIDs, readFormats := privacyTOTPPlanBindings(t, target.tenant, target.user)
			var samples []time.Duration
			for sample := 0; sample < 4; sample++ {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer tx.Rollback(context.Background())
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
						t.Fatal("bound original point queries", err)
					}
					native := tx.Conn().PgConn()
					started := time.Now()
					rows := pgx.RowsFromResultReader(pgtype.NewMap(), native.ExecParams(ctx, userAnonymizeFactorRootSQL, readValues, readOIDs, readFormats, nil))
					root, err := readUserAnonymizeFactorRoot(rows)
					if target.exhausted {
						var forbidden identity.ForbiddenError
						if !errors.As(err, &forbidden) {
							t.Fatal("native maximum factor generation did not deny", err)
						}
					} else if err != nil || (root.presence == userAnonymizeFactorPresent) != target.present || root.active != target.active {
						t.Fatal("factor point read changed scope, absence or count", root, err)
					}
					if target.present {
						writeValues, writeOIDs, writeFormats := privacyTOTPPlanBindings(t, target.tenant, target.user, target.version, target.active)
						if sample == 0 {
							if _, err := tx.Exec(ctx, "SAVEPOINT factor_authority_plan"); err != nil {
								t.Fatal(err)
							}
							privacyTOTPPlanEvidence(t, ctx, native, userAnonymizeFactorAdvanceSQL, writeValues, writeOIDs, writeFormats, 0, 1, 2)
							if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT factor_authority_plan"); err != nil {
								t.Fatal(err)
							}
						}
						result := native.ExecParams(ctx, userAnonymizeFactorAdvanceSQL, writeValues, writeOIDs, writeFormats, nil).Read()
						want := int64(1)
						if target.exhausted {
							want = 0
						}
						if result.Err != nil || result.CommandTag.RowsAffected() != want {
							t.Fatal("native CAS updated an incorrect root count", result.CommandTag.RowsAffected(), result.Err)
						}
						stale := native.ExecParams(ctx, userAnonymizeFactorAdvanceSQL, writeValues, writeOIDs, writeFormats, nil).Read()
						if stale.Err != nil || stale.CommandTag.RowsAffected() != 0 {
							t.Fatal("same generation advanced twice", stale.Err)
						}
						var version string
						var active int32
						if err := tx.QueryRow(ctx, userAnonymizeFactorRootSQL, target.tenant, target.user).Scan(&version, &active); err != nil || active != target.active {
							t.Fatal("epoch update changed the retained active-factor count", err)
						}
						wantVersion := target.version
						if want == 1 {
							wantVersion = strconv.FormatUint(root.version+1, 10)
						}
						if version != wantVersion {
							t.Fatal("CAS did not retain or advance the exact stored generation")
						}
					}
					if sample != 0 {
						samples = append(samples, time.Since(started))
					}
					if sample == 0 {
						expectedRead := 0
						if target.present {
							expectedRead = 1
						}
						privacyTOTPPlanEvidence(t, ctx, native, userAnonymizeFactorRootSQL, readValues, readOIDs, readFormats, expectedRead, 1, 2)
					}
				}()
			}
			t.Logf("warm read/CAS/stale-CAS client samples=%v; original writes rolled back after each sample", samples)
			if target.present {
				var version string
				var active int32
				if err := pool.Raw().QueryRow(ctx, userAnonymizeFactorRootSQL, target.tenant, target.user).Scan(&version, &active); err != nil || version != target.version || active != target.active {
					t.Fatal("rollback failed to preserve the original root", err)
				}
			}
		})
	}
}

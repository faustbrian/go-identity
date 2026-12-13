//go:build integration

package mfapostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeTOTPURIOutputPageQueriesAtScale(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, URIRevealMigrationSource{Base: otpReplacementNativeRemovalHistory(), Version: 11})
	if _, err := f.pool.Raw().Exec(f.ctx, replacementOutputOriginsSeedSQL+totpURIOutputPageRevealSeedSQL); err != nil {
		t.Fatal("seed native URI query distribution", err)
	}
	for _, target := range []struct {
		name, tenant, user string
		offset, rows       int
	}{
		{"dense-first", "tenant-hot", "origin-1", -1, 65},
		{"dense-middle", "tenant-hot", "origin-1", 3000, 65},
		{"dense-tail", "tenant-hot", "origin-1", 5999, 1},
		{"empty-tail", "tenant-hot", "origin-1", 6000, 0},
		{"hot-sparse", "tenant-hot", "origin-2", -1, 1},
		{"cold-sparse", "tenant-1", "origin-4801", -1, 1},
		{"absent-subject", "tenant-hot", "absent", -1, 0},
		{"foreign-tenant", "absent", "origin-1", -1, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			cursor := ""
			if target.offset >= 0 {
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id OFFSET $3 LIMIT 1`, target.tenant, target.user, target.offset).Scan(&cursor); err != nil {
					t.Fatal(err)
				}
			}
			var samples []time.Duration
			for sample := 0; sample < 4; sample++ {
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer tx.Rollback(context.Background())
					if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					origins, err := readUserAnonymizeTOTPURIOutputOrigins(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: identity.TenantID(target.tenant), UserID: identity.UserID(target.user)}, cursor, 64)
					elapsed := time.Since(started)
					if err != nil || len(origins) != target.rows {
						t.Fatal("URI query exceeded or lost native factor prefix", len(origins), err)
					}
					var expectedCandidates int
					if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM (SELECT reveal_command_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id>$3 ORDER BY factor_id LIMIT 65) p WHERE reveal_command_id IS NOT NULL`, target.tenant, target.user, cursor).Scan(&expectedCandidates); err != nil {
						t.Fatal(err)
					}
					candidates := 0
					for _, origin := range origins {
						if origin.original != "" {
							candidates++
						}
					}
					if candidates != expectedCandidates {
						t.Fatal("URI matching changed retained prefix semantics", candidates, expectedCandidates)
					}
					if sample != 0 {
						samples = append(samples, elapsed)
						return
					}
					values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user, cursor, int32(65))
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeTOTPURIOutputPageSQL, values, oids, formats, target.rows, 65, 65)
				}()
			}
			t.Logf("native URI prefix query: one discarded warmup, three warm client samples=%v; no cold-cache/concurrent-load/production latency claim", samples)
		})
	}
	var engine, columns, indexes string
	var factors, subjects, hot int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='totp_factors'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename='totp_factors'),
 (SELECT count(*) FROM identity_mfa.totp_factors),(SELECT count(*) FROM identity_mfa.factor_authorities),
 (SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-hot')`).Scan(&engine, &columns, &indexes, &factors, &subjects, &hot); err != nil || factors != 12000 || subjects != 6000 || hot != 4800 {
		t.Fatal("URI query fixture scale differs from declared distribution", factors, subjects, hot, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; 12000 factors, 6000 subjects, 4800 hot-tenant subjects, dense subject 6001 rows; typed native binds=text,text,text,int4. New query incremental origin-read cost only; one admitted read and at most64 exact kernel dispatches per page. Real admission and kernel operation cost are separate Reference proof.", engine, columns, indexes)
}

//go:build integration

package passwordpostgres

import (
	"context"
	"strings"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type firstPasswordMaterialPlanCase struct {
	name, tenant, user string
	legacy, missing    bool
}

// The registered phase measures the exact material SQL through the real Work
// encoder. It intentionally aborts every sample after the final material read.
// This query witness does not authenticate an OTP or substitute for the real
// material helper's separate atomic coordinator integration test.
type firstPasswordMaterialPlanPhase struct {
	firstPasswordMaterialPhase
	t       *testing.T
	args    []any
	want    bool
	legacy  bool
	sample  int
	reached bool
}

// AdmitFeaturePreparation scopes admission to this registered witness, not
// the embedded material phase, which is not itself a registered owner.
func (p *firstPasswordMaterialPlanPhase) AdmitFeaturePreparation(_ context.Context, w kernel.Work, c identity.Command) error {
	if _, _, _, err := w.FeatureScope(p); err != nil {
		return err
	}
	return p.ValidateFeatureCommand(c, kernel.CommandPlan{})
}

func (p *firstPasswordMaterialPlanPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	started := time.Now()
	if got := firstPasswordMaterialPlanBool(p.t, ctx, w, firstPasswordMaterialAbsentSQL, p.args[:2]); got != p.legacy {
		p.t.Fatal("native absence read differs from measured case")
	}
	absence := time.Since(started)
	if err := w.CreateFirstPasswordCredential(ctx, p, c, p.intent); err != nil {
		return identity.FeatureReceipt{}, err
	}
	started = time.Now()
	n, err := w.Exec(ctx, firstPasswordMaterialInsertSQL, p.args...)
	insert := time.Since(started)
	wantRows := int64(0)
	if p.want {
		wantRows = 1
	}
	if err != nil || n != wantRows {
		p.t.Fatal("native material insert differs from measured case", n, err)
	}
	started = time.Now()
	if got := firstPasswordMaterialPlanBool(p.t, ctx, w, firstPasswordMaterialFinalSQL, p.args); got != p.want {
		p.t.Fatal("native final material read differs from measured case")
	}
	final := time.Since(started)
	p.reached = true
	if p.sample != 0 {
		p.t.Logf("sample=%d actual Work client absence=%s insert=%s final=%s; inserted=%d", p.sample, absence, insert, final, n)
	}
	return identity.FeatureReceipt{}, identity.ForbiddenError{}
}

func firstPasswordMaterialPlanBool(t *testing.T, ctx context.Context, w kernel.Work, sql string, args []any) bool {
	t.Helper()
	rows, err := w.Query(ctx, sql, args...)
	if err != nil {
		t.Fatal("native measured query", err)
	}
	defer rows.Close()
	var result bool
	if !rows.Next() || rows.Scan(&result) != nil || rows.Next() || rows.Err() != nil {
		t.Fatal("native measured query returned invalid rows")
	}
	return result
}

func TestFirstPasswordMaterialQueryPlansPostgres(t *testing.T) {
	ctx, pool, directory := firstPasswordMaterialDatabase(t)
	spec, _, hash, policy := firstPasswordMaterialFixture(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version)
SELECT CASE WHEN n%100=0 THEN 'sparse' ELSE 'dense' END,'user-'||n::text,'active',101,7,11,13 FROM generate_series(1,20000) n;
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
SELECT u.tenant_id,u.user_id,'passkey-'||n::text,2,'passkey',1,true FROM identity.users u CROSS JOIN generate_series(1,3) n;
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
SELECT 'sparse','user-20000','extra-passkey-'||n::text,2,'passkey',1,true FROM generate_series(1,500) n`); err != nil {
		t.Fatal("populate skewed material corpus", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash)
SELECT tenant_id,user_id,'passkey-1',9,'argon2id',$1 FROM identity.users WHERE split_part(user_id,'-',2)::int%2=1 OR user_id='user-100'`, hash.String()); err != nil {
		t.Fatal("populate retained conflicting material", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.users; ANALYZE identity.credential_references; ANALYZE identity_password.credentials`); err != nil {
		t.Fatal(err)
	}
	var engine, indexes, columns string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
(SELECT string_agg(indexdef,'; ' ORDER BY schemaname,tablename,indexname) FROM pg_indexes WHERE (schemaname='identity' AND tablename IN ('users','credential_references')) OR (schemaname='identity_password' AND tablename='credentials')),
(SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),'; ' ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns WHERE (table_schema='identity' AND table_name IN ('users','credential_references')) OR (table_schema='identity_password' AND table_name='credentials'))`).Scan(&engine, &indexes, &columns); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s; indexes=%s; columns=%s; users=20000 (19800 dense,200 sparse), references=60500, legacy material=10001, one user has 503 passkeys", engine, indexes, columns)
	t.Log("New material queries have no predecessor baseline. One discarded warmup and three warm serial samples per case. Actual native queries use registered coordinator Work; separate EXPLAIN uses the same fixed string/TextOID/binary bindings because Work correctly rejects EXPLAIN. Samples roll back. Timings exclude pool/setup/commit and include row transfer; synthetic tenant/per-user skew is not production distribution, cold cache, concurrent throughput, full authentication or durable commit proof. Defensive conflicting/missing insert and final predicates are measured even though the normal owner rejects earlier.")
	repository, err := NewRepository(pool, Config{MaximumDuration: time.Second, HashPolicy: policy})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []firstPasswordMaterialPlanCase{{"dense-create", "dense", "user-2", false, false}, {"sparse-create", "sparse", "user-200", false, false}, {"dense-conflicting-material", "dense", "user-1", true, false}, {"sparse-conflicting-material", "sparse", "user-100", true, false}, {"high-user-fanout", "sparse", "user-20000", false, false}, {"no-match", "missing-tenant", "missing-user", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			args := []any{tc.tenant, tc.user, "planned-initial-password", string(hash.Algorithm()), hash.String(), "7", "11", "13"}
			for sample := range 4 {
				s, intent := spec, kernel.FirstPasswordIntent{Credential: identity.CredentialRef{TenantID: identity.TenantID(tc.tenant), UserID: identity.UserID(tc.user), ID: "planned-initial-password", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1}, Authority: kernel.UserAuthorityAdmission{UserAuthorityVersion: 7, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13}}
				if tc.missing {
					intent.Credential.TenantID, intent.Credential.UserID = "dense", "user-2"
				}
				s.Binding.CommandID, err = identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				s.Binding.CorrelationID = string(s.Binding.CommandID)
				s.Binding.TenantID, s.Binding.UserID, s.Binding.ActorID = intent.Credential.TenantID, intent.Credential.UserID, identity.ActorID(intent.Credential.UserID)
				s.Binding.RecordID = string(intent.Credential.ID)
				s.Fields, err = kernel.FirstPasswordFields(intent)
				if err != nil {
					t.Fatal(err)
				}
				c := firstPasswordMaterialCommand(t, s, hash)
				p := &firstPasswordMaterialPlanPhase{firstPasswordMaterialPhase: firstPasswordMaterialPhase{repository: repository, command: c, intent: intent}, t: t, args: args, want: !tc.legacy && !tc.missing, legacy: tc.legacy, sample: sample}
				audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
				if err != nil {
					t.Fatal(err)
				}
				outbox, err := lifecyclepg.NewContributor()
				if err != nil {
					t.Fatal(err)
				}
				otp := &firstPasswordMaterialOTP{command: c}
				registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, audits, outbox, p, otp})
				if err != nil {
					t.Fatal(err)
				}
				coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
				if err != nil {
					t.Fatal(err)
				}
				plan, err := prepareFirstPasswordMaterialOTP(ctx, pool, coordinator, otp, s.Binding, firstPasswordMaterialPlan(t, s.Binding, registry.Descriptors()))
				if err != nil {
					t.Fatal(err)
				}
				reservation, _, err := coordinator.ReserveOTPCommand(ctx, s.Binding, c, plan)
				if err != nil {
					t.Fatal(err)
				}
				w, err := coordinator.Begin(ctx, reservation)
				if err != nil {
					t.Fatal(err)
				}
				defer coordinator.Abort(w, identity.UnavailableError{})
				_, err = coordinator.ApplyFeature(ctx, w, c)
				result, abortErr := coordinator.Abort(w, err)
				if !p.reached || err == nil || abortErr == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("native measured material did not roll back", result.Outcome, abortErr)
				}
			}
			for _, query := range []struct {
				name, sql string
				arity     int
			}{{"all-material-absence", firstPasswordMaterialAbsentSQL, 2}, {"initial-material-insert", firstPasswordMaterialInsertSQL, 8}, {"final-material-fence", firstPasswordMaterialFinalSQL, 8}} {
				t.Run(query.name, func(t *testing.T) {
					for sample := range 4 {
						func() {
							tx, err := pool.Raw().Begin(ctx)
							if err != nil {
								t.Fatal(err)
							}
							defer func() {
								cleanup, done := context.WithTimeout(context.Background(), 2*time.Second)
								defer done()
								if err := tx.Rollback(cleanup); err != nil {
									t.Error("material plan rollback", err)
								}
							}()
							if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'`); err != nil {
								t.Fatal(err)
							}
							if query.arity == 8 && !tc.missing {
								if _, err := tx.Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,$3,1,'identity/password',1,true)`, args[:3]...); err != nil {
									t.Fatal(err)
								}
								if query.name == "final-material-fence" && !tc.legacy {
									if _, err := tx.Exec(ctx, firstPasswordMaterialInsertSQL, args...); err != nil {
										t.Fatal(err)
									}
								}
							}
							codecs := pgtype.NewMap()
							values, oids, formats := make([][]byte, query.arity), make([]uint32, query.arity), make([]int16, query.arity)
							for n, arg := range args[:query.arity] {
								if _, ok := arg.(string); !ok {
									t.Fatal("native material binding is not a string")
								}
								oids[n], formats[n] = pgtype.TextOID, pgtype.BinaryFormatCode
								values[n], err = codecs.Encode(oids[n], formats[n], arg, make([]byte, 0))
								if err != nil {
									t.Fatal(err)
								}
							}
							rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query.sql, values, oids, formats, nil))
							var lines []string
							for rows.Next() {
								var line string
								if err := rows.Scan(&line); err != nil {
									rows.Close()
									t.Fatal(err)
								}
								lines = append(lines, line)
							}
							plan := strings.ReplaceAll(strings.Join(lines, "\n"), hash.String(), "[redacted-verifier]")
							if err := rows.Err(); err != nil || strings.Contains(plan, "Seq Scan") || !strings.Contains(plan, "Index Cond:") {
								t.Fatal("material query lost account-bounded access", plan, err)
							}
							if sample != 0 {
								t.Logf("sample=%d exact SQL=%s; all Go bindings=string; OIDs=%v formats=%v; plan=%s", sample, query.sql, oids, formats, plan)
							}
						}()
					}
				})
			}
		})
	}
	var users, refs, materials int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.credential_references),(SELECT count(*) FROM identity_password.credentials)`).Scan(&users, &refs, &materials); err != nil || users != 20000 || refs != 60500 || materials != 10001 {
		t.Fatal("material measurements changed the rollback corpus", users, refs, materials, err)
	}
}

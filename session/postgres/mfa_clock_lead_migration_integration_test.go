//go:build integration

package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

const clockLeadSchema = "clock_lead_sessions"

func clockLeadBase() []migrations.Source {
	const schema = clockLeadSchema
	return []migrations.Source{
		MigrationSource{Schema: schema, Version: 1}, CSRFMigrationSource{Schema: schema, Version: 2}, OTPMigrationSource{Schema: schema, Version: 3},
		CredentialContinuationMigrationSource{Schema: schema, Version: 4}, MagicLinkMigrationSource{Schema: schema, Version: 5}, MFAMigrationSource{Schema: schema, Version: 6},
		PasswordMFAMigrationSource{Schema: schema, Version: 7}, MFARecoveryMigrationSource{Schema: schema, Version: 8}, MFAOTPRecordMigrationSource{Schema: schema, Version: 9},
	}
}

func clockLeadOAuth() migrations.Source {
	return OAuthMFAMigrationSource{Schema: clockLeadSchema, Version: 80, ValidationVersion: 81}
}

// TestMFAClockLeadMigrationPostgres installs each supported record-constraint
// history on PostgreSQL, populates the session table, and upgrades it with
// MFAClockLeadMigrationSource, running every stage twice. A password/TOTP,
// recovery-code or security-key record whose application-stamped proof or
// continuation deadline leads the database-stamped VerifiedAt within
// identity.MaximumStampLead is refused before the upgrade and admitted after
// it; one beyond the lead stays refused.
func TestMFAClockLeadMigrationPostgres(t *testing.T) {
	const schema = clockLeadSchema
	full := append(clockLeadBase(),
		PasskeyMFAMigrationSource{Schema: schema, Version: 10, PreviousConstraint: "session_record_binding_v9"},
		TrustedDeviceRecordMigrationSource{Schema: schema, Version: 20, PreviousConstraint: "session_record_binding_passkey_mfa_v1"},
		PasswordMFAMigrationSource{Schema: schema, Version: 30, PreviousConstraint: "session_record_binding_trusted_device_v1"},
		SecurityKeyMFARecordMigrationSource{Schema: schema, Version: 40, PreviousConstraint: "session_record_binding_password_mfa_v1"},
		PhoneOTPMFARecordMigrationSource{Schema: schema, Version: 50, PreviousConstraint: "session_record_binding_security_key_mfa_v1"},
		OrganizationMFAPasswordRecordMigrationSource{Schema: schema, Version: 60, PreviousConstraint: "session_record_binding_phone_otp_mfa_v1"},
		clockLeadOAuth(),
	)
	for _, tc := range []struct {
		name        string
		history     []migrations.Source
		securityKey bool
	}{
		{"every record source then OAuth MFA", full, true},
		{"v9 then OAuth MFA", append(clockLeadBase(), clockLeadOAuth()), false},
		{"v9, security key then OAuth MFA", append(clockLeadBase(), SecurityKeyMFARecordMigrationSource{Schema: schema, Version: 40, PreviousConstraint: "session_record_binding_v9"}, clockLeadOAuth()), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, pool, _ := anonymousSessionDatabase(t)
			installClockLeadHistory(t, ctx, pool, tc.history)
			spec := seedClockLeadSession(t, ctx, pool)
			retained := clockLeadRow(t, ctx, pool)
			if err := RequireOAuthMFASessionSchema(ctx, pool, schema); err != nil {
				t.Fatal("OAuth MFA readiness before the clock lead", err)
			}
			before := clockLeadConstraints(t, ctx, pool)
			t.Logf("before: %v", constraintNames(before))
			previous, ok := before[oauthMFARecordConstraint]
			if !ok || len(before) != 2 || !before[oauthMFAContinuationConstraint].validated {
				t.Fatal("unexpected installed checks", constraintNames(before))
			}
			methods := []string{"totp", "recovery-code"}
			if tc.securityKey {
				methods = append(methods, "security-key")
			}
			probe := func(method string, lead time.Duration, want bool) {
				t.Helper()
				record, err := clockLeadRecordMethod(t, method, lead)
				if err != nil {
					t.Fatal("Go owner refused the probe record", method, lead, err)
				}
				payload, expires, err := encodeRecord(record)
				if err != nil {
					t.Fatal(err)
				}
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				_, err = tx.Exec(ctx, `UPDATE clock_lead_sessions.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id=$3 AND session_id=$4`, payload, expires, spec.TenantID, spec.SessionID)
				if want && err != nil {
					t.Fatal("record check refused a lead within the maximum", method, lead, err)
				}
				if denied, ok := errors.AsType[*pgconn.PgError](err); !want && (!ok || denied.Code != "23514") {
					t.Fatal("record check admitted a refused lead", method, lead, err)
				}
			}
			for _, method := range methods {
				probe(method, 0, true)
				probe(method, 100*time.Millisecond, false)
			}
			history, err := (MFAClockLeadMigrationSource{Schema: schema, Version: 100}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for i, step := range history {
				// Every stage is run twice; the rerun must succeed and change nothing.
				runClockLeadStep(t, ctx, pool, step)
				first := clockLeadConstraints(t, ctx, pool)
				runClockLeadStep(t, ctx, pool, step)
				if again := clockLeadConstraints(t, ctx, pool); fmt.Sprint(again) != fmt.Sprint(first) {
					t.Fatal("rerun changed the installed checks", step.Name())
				}
				if i < 2 {
					probe("totp", 100*time.Millisecond, false) // the OAuth MFA check still applies
				}
			}
			after := clockLeadConstraints(t, ctx, pool)
			t.Logf("after: %v", constraintNames(after))
			replacement, ok := after[mfaClockLeadConstraint]
			continuation, renamed := after[mfaClockLeadContinuationConstraint]
			if !ok || !renamed || len(after) != 2 || !continuation.validated || continuation.definition != before[oauthMFAContinuationConstraint].definition {
				t.Fatal("OAuth MFA pair not replaced by the clock-lead pair", constraintNames(after))
			}
			want := previous.definition
			for _, clause := range mfaClockLeadClauses(identity.MaximumStampLead) {
				if !strings.Contains(want, clause[0]) {
					t.Fatal("predecessor lacks clause", clause[0])
				}
				want = strings.ReplaceAll(want, clause[0], clause[1])
			}
			if replacement.definition != want || !replacement.validated {
				t.Fatalf("installed replacement differs from the predecessor plus the lead:\n%s\nwant\n%s", replacement.definition, want)
			}
			if clockLeadRow(t, ctx, pool) != retained {
				t.Fatal("migration rewrote a stored record")
			}
			if err := RequireOAuthMFASessionSchema(ctx, pool, schema); err != nil {
				t.Fatal("OAuth MFA readiness after the clock lead", err)
			}
			for _, method := range methods {
				probe(method, 0, true)
				probe(method, 100*time.Millisecond, true)
				probe(method, identity.MaximumStampLead, true)
			}
			// The Go owner refuses a record beyond the lead, so shift one stamp
			// of an admitted record in SQL and require the check to refuse it.
			for _, method := range methods {
				record, err := clockLeadRecordMethod(t, method, 0)
				if err != nil {
					t.Fatal(err)
				}
				payload, _, err := encodeRecord(record)
				if err != nil {
					t.Fatal(err)
				}
				for _, shift := range []struct {
					sql      string
					admitted bool
				}{
					{`jsonb_set($1::jsonb,'{Authentication,Proof,IssuedAt}',to_jsonb(to_char(((($1::jsonb)->'MFA'->>'VerifiedAt')::timestamptz+interval '4 seconds') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))`, true},
					{`jsonb_set($1::jsonb,'{Authentication,Proof,IssuedAt}',to_jsonb(to_char(((($1::jsonb)->'MFA'->>'VerifiedAt')::timestamptz+interval '6 seconds') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))`, false},
					{`jsonb_set($1::jsonb,'{MFA,ValidUntil}',to_jsonb(to_char(((($1::jsonb)->'MFA'->>'VerifiedAt')::timestamptz+interval '5 minutes 4 seconds') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))`, true},
					{`jsonb_set($1::jsonb,'{MFA,ValidUntil}',to_jsonb(to_char(((($1::jsonb)->'MFA'->>'VerifiedAt')::timestamptz+interval '5 minutes 6 seconds') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))`, false},
				} {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					_, err = tx.Exec(ctx, `UPDATE clock_lead_sessions.sessions SET record=`+shift.sql, payload)
					_ = tx.Rollback(ctx)
					if shift.admitted && err != nil {
						t.Fatal("record check refused a lead within the maximum", method, shift.sql, err)
					}
					if denied, ok := errors.AsType[*pgconn.PgError](err); !shift.admitted && (!ok || denied.Code != "23514") {
						t.Fatal("record check admitted a lead beyond the maximum", method, shift.sql, err)
					}
				}
			}
			var definition string
			if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='clock_lead_sessions.sessions'::regclass AND conname=$1`, mfaClockLeadConstraint).Scan(&definition); err != nil || !strings.Contains(definition, "'00:00:05'::interval") || !strings.Contains(definition, "'00:05:05'::interval") || strings.Contains(definition, "'00:05:00'::interval") {
				t.Fatal("pg_get_constraintdef lost the lead", err)
			}
		})
	}
}

// TestMFAClockLeadInstallOrderPostgres proves the clock lead refuses a history
// without OAuth MFA or v9, and that no earlier record source follows it.
func TestMFAClockLeadInstallOrderPostgres(t *testing.T) {
	const schema = clockLeadSchema
	refuses := func(t *testing.T, history []migrations.Source, message string) {
		t.Helper()
		ctx, pool, _ := anonymousSessionDatabase(t)
		installClockLeadHistory(t, ctx, pool, history)
		seedClockLeadSession(t, ctx, pool)
		before := clockLeadConstraints(t, ctx, pool)
		steps, err := (MFAClockLeadMigrationSource{Schema: schema, Version: 100}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			_, err = pool.Raw().Exec(ctx, steps[0].UpSQL())
			denied, ok := errors.AsType[*pgconn.PgError](err)
			if !ok || denied.Code != "55000" || !strings.Contains(denied.Message, message) {
				t.Fatal("clock lead did not refuse the history", message, err)
			}
		}
		if fmt.Sprint(clockLeadConstraints(t, ctx, pool)) != fmt.Sprint(before) {
			t.Fatal("refused expansion changed the installed checks")
		}
	}
	t.Run("without OAuth MFA", func(t *testing.T) {
		refuses(t, clockLeadBase(), "requires OAuthMFAMigrationSource")
	})
	t.Run("without v9", func(t *testing.T) {
		refuses(t, append(clockLeadBase()[:8], clockLeadOAuth()), "requires MFAOTPRecordMigrationSource")
	})
	t.Run("earlier record sources cannot follow it", func(t *testing.T) {
		for _, later := range []migrations.Source{
			PasskeyMFAMigrationSource{Schema: schema, Version: 200, PreviousConstraint: "session_record_binding_v9"},
			TrustedDeviceRecordMigrationSource{Schema: schema, Version: 200, PreviousConstraint: "session_record_binding_v9"},
			PasswordMFAMigrationSource{Schema: schema, Version: 200, PreviousConstraint: "session_record_binding_trusted_device_v1"},
			SecurityKeyMFARecordMigrationSource{Schema: schema, Version: 200, PreviousConstraint: "session_record_binding_v9"},
			PhoneOTPMFARecordMigrationSource{Schema: schema, Version: 200, PreviousConstraint: "session_record_binding_v9"},
			OrganizationMFAPasswordRecordMigrationSource{Schema: schema, Version: 200, PreviousConstraint: "session_record_binding_v9"},
			MFARecoveryMigrationSource{Schema: schema, Version: 200},
			MFAOTPRecordMigrationSource{Schema: schema, Version: 200},
			PasswordMFAMigrationSource{Schema: schema, Version: 200},
		} {
			t.Run(fmt.Sprintf("%T", later), func(t *testing.T) {
				ctx, pool, _ := anonymousSessionDatabase(t)
				installClockLeadHistory(t, ctx, pool, append(clockLeadBase(), clockLeadOAuth(), MFAClockLeadMigrationSource{Schema: schema, Version: 100}))
				seedClockLeadSession(t, ctx, pool)
				installed := clockLeadConstraints(t, ctx, pool)
				steps, err := later.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, err = tx.Exec(ctx, steps[0].UpSQL())
				_ = tx.Rollback(ctx)
				if err == nil {
					t.Fatal("record source followed the clock lead")
				}
				t.Logf("refused: %v", err)
				if fmt.Sprint(clockLeadConstraints(t, ctx, pool)) != fmt.Sprint(installed) {
					t.Fatal("refused source changed the installed checks")
				}
			})
		}
	})
}

func installClockLeadHistory(t *testing.T, ctx context.Context, pool *database.Pool, history []migrations.Source) {
	t.Helper()
	for _, source := range history {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			runClockLeadStep(t, ctx, pool, step)
		}
	}
}

// seedClockLeadSession stores one valid password/TOTP session.
func seedClockLeadSession(t *testing.T, ctx context.Context, pool *database.Pool) sessionSpecIDs {
	t.Helper()
	seed, err := clockLeadRecord(t, 0)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := seed.Bindings()
	wire, expiry, err := encodeRecord(seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, spec.TenantID, spec.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO clock_lead_sessions.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,$4,'active',$5)`, spec.TenantID, spec.FamilyID, spec.UserID, fmt.Sprint(spec.FamilyVersion), spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO clock_lead_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10::jsonb)`, spec.TenantID, spec.SessionID, spec.UserID, spec.FamilyID, fmt.Sprint(spec.Version), fmt.Sprint(spec.FamilyVersion), int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, wire); err != nil {
		t.Fatal("seed populated password/TOTP record", err)
	}
	return sessionSpecIDs{TenantID: string(spec.TenantID), SessionID: spec.SessionID}
}

type sessionSpecIDs struct{ TenantID, SessionID string }

func runClockLeadStep(t *testing.T, ctx context.Context, pool *database.Pool, step migrations.Migration) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, step.UpSQL()); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(step.Name(), err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

type clockLeadCheck struct {
	definition string
	validated  bool
}

// clockLeadConstraints returns the record-binding and continuation CHECKs.
func clockLeadConstraints(t *testing.T, ctx context.Context, pool *database.Pool) map[string]clockLeadCheck {
	t.Helper()
	rows, err := pool.Raw().Query(ctx, `SELECT conname, pg_get_constraintdef(oid), convalidated FROM pg_constraint WHERE conrelid='clock_lead_sessions.sessions'::regclass AND contype='c' AND (conname LIKE 'session_record_binding_%' OR conname LIKE 'session_credential_continuation_%')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]clockLeadCheck{}
	for rows.Next() {
		var name string
		var c clockLeadCheck
		if err := rows.Scan(&name, &c.definition, &c.validated); err != nil {
			t.Fatal(err)
		}
		out[name] = c
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return out
}

func constraintNames(checks map[string]clockLeadCheck) []string {
	var names []string
	for name, c := range checks {
		names = append(names, fmt.Sprintf("%s(validated=%t)", name, c.validated))
	}
	return names
}

func clockLeadRow(t *testing.T, ctx context.Context, pool *database.Pool) string {
	t.Helper()
	var value string
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM clock_lead_sessions.sessions`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

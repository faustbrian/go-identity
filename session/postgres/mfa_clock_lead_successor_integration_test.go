//go:build integration

package postgres

import (
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The clock lead installs first, after only password TOTP, and the recovery,
// OTP, passkey and trusted-device record sources are enabled afterwards. Each
// must accept the clock-lead CHECK as its predecessor, keep its name, and
// neither reinstall the strict ordering for earlier records nor add it for
// its own: after every step a proof or ceiling leading the database-stamped
// VerifiedAt by 100ms stores and a lead beyond the maximum is refused.
func TestMFAClockLeadSuccessorsKeepTheLeadPostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const schema = "clock_lead_successor"
	apply := func(source migrations.Source) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install", step.Name(), err)
			}
		}
	}
	for _, source := range []migrations.Source{
		IssueMigrationSource{Base: RevocationMigrationSource{Base: MigrationSource{Schema: schema, Version: 20}, Version: 21}, Version: 22},
		CSRFMigrationSource{Schema: schema, Version: 23},
		OTPMigrationSource{Schema: schema, Version: 24},
		CredentialContinuationMigrationSource{Schema: schema, Version: 25},
		MagicLinkMigrationSource{Schema: schema, Version: 26},
		MFAMigrationSource{Schema: schema, Version: 27},
		PasswordMFAMigrationSource{Schema: schema, Version: 28},
		MFAClockLeadMigrationSource{Schema: schema, Version: 29, PreviousConstraint: "session_record_binding_v7"},
	} {
		apply(source)
	}
	record, s, err := passwordMFARecordWithLeadingProof(t, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	wire, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	verified := s.LastActivityAt
	stamp := func(lead time.Duration) string { return verified.Add(lead).UTC().Format(time.RFC3339Nano) }
	// variant reshapes the password TOTP record into another factor profile.
	variant := func(edits string, args ...any) string {
		t.Helper()
		var out string
		if err := pool.Raw().QueryRow(ctx, `SELECT (`+edits+`)::text`, append([]any{string(wire)}, args...)...).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// lead sets the proof lead and the ceiling lead of one record shape.
	lead := func(shape string, proof, ceiling time.Duration) string {
		t.Helper()
		var out string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_set(jsonb_set(jsonb_set($1::jsonb,'{Authentication,Proof,IssuedAt}',to_jsonb($2::text)),'{MFA,ValidUntil}',to_jsonb($3::text)),'{Authentication,Proof,ExpiresAt}',to_jsonb($3::text))::text`, shape, stamp(proof), stamp(5*time.Minute+ceiling)).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	probes := 0
	check := func(step string, shapes map[string]string) {
		t.Helper()
		var names []string
		rows, err := pool.Raw().Query(ctx, `SELECT conname::text FROM pg_catalog.pg_constraint WHERE conrelid=$1::regclass AND conname LIKE 'session_record_binding_%' AND convalidated`, schema+".sessions")
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			names = append(names, name)
		}
		rows.Close()
		if len(names) != 1 || names[0] != "session_record_binding_clock_lead_v1" {
			t.Fatal(step, "did not leave exactly the clock-lead record CHECK", names)
		}
		probes++
		table := "probe_" + strconv.Itoa(probes)
		if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.`+table+` (LIKE `+pgx.Identifier{schema}.Sanitize()+`.sessions INCLUDING CONSTRAINTS)`); err != nil {
			t.Fatal(err)
		}
		insert := func(payload string) error {
			_, err := pool.Raw().Exec(ctx, `INSERT INTO public.`+table+`(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,'active',$7,$8,$9,$10::jsonb)`,
				string(s.TenantID), s.SessionID, string(s.UserID), s.FamilyID, strconv.FormatUint(s.Version, 10), strconv.FormatUint(s.FamilyVersion, 10), int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], expiry, payload)
			if err == nil {
				_, err = pool.Raw().Exec(ctx, `TRUNCATE public.`+table)
			}
			return err
		}
		refused := func(err error) bool {
			var pgErr *pgconn.PgError
			return errors.As(err, &pgErr) && pgErr.Code == "23514"
		}
		for name, shape := range shapes {
			if err := insert(lead(shape, 100*time.Millisecond, 0)); err != nil {
				t.Fatal(step, name, "refused a proof leading VerifiedAt by 100ms", err)
			}
			if err := insert(lead(shape, 0, 100*time.Millisecond)); err != nil {
				t.Fatal(step, name, "refused a ValidUntil leading VerifiedAt+5m by 100ms", err)
			}
			if err := insert(lead(shape, identity.MaximumStampLead+time.Second, 0)); !refused(err) {
				t.Fatal(step, name, "admitted a proof leading beyond the maximum stamp lead", err)
			}
			if err := insert(lead(shape, 0, identity.MaximumStampLead+time.Second)); !refused(err) {
				t.Fatal(step, name, "admitted a ValidUntil leading beyond the maximum stamp lead", err)
			}
		}
	}
	totp := string(wire)
	recovery := variant(`jsonb_set(jsonb_set(jsonb_set(jsonb_set($1::jsonb,'{Schema}','15'),'{MFA,Method}','"recovery-code"'),'{MFA,RecoverySetID}','"BwcHBwcHBwcHBwcHBwcHBw"'),'{MFA,RecoverySetVersion}','1')`)
	otp := variant(`jsonb_set(jsonb_set($1::jsonb,'{Schema}','19'),'{MFA,Method}','"otp"')`)
	passkey := variant(`jsonb_set(jsonb_set(jsonb_set(jsonb_set($1::jsonb,'{Authentication,Proof,Method}','"passkey"'),'{Authentication,Proof,Assurance}','3'),'{Authentication,Proof,Purpose}',to_jsonb($2::text)),'{Authority,Passkey}','{"Present":true,"Binding":{"ScopeKey":"passkey/a","Version":1}}')`, string(session.PasskeyMFAPrimaryPurpose))
	check("clock lead", map[string]string{"totp": totp})
	apply(MFARecoveryMigrationSource{Schema: schema, Version: 30, PreviousConstraint: "session_record_binding_clock_lead_v1"})
	check("recovery", map[string]string{"totp": totp, "recovery": recovery})
	apply(MFAOTPRecordMigrationSource{Schema: schema, Version: 31, PreviousConstraint: "session_record_binding_clock_lead_v1"})
	check("otp", map[string]string{"totp": totp, "recovery": recovery, "otp": otp})
	apply(PasskeyMFAMigrationSource{Schema: schema, Version: 32, PreviousConstraint: "session_record_binding_clock_lead_v1", PreviousContinuation: "session_credential_continuation_v6"})
	check("passkey", map[string]string{"totp": totp, "recovery": recovery, "otp": otp, "passkey": passkey})
	apply(TrustedDeviceRecordMigrationSource{Schema: schema, Version: 33, PreviousConstraint: "session_record_binding_clock_lead_v1", PreviousContinuation: "session_credential_continuation_passkey_mfa_v1"})
	check("trusted device", map[string]string{"totp": totp, "recovery": recovery, "otp": otp, "passkey": passkey})
}

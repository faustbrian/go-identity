//go:build integration

package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity/session"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

// Storage/migration oracle only: real native histories, JSONB constraints and
// the native record codec. No SMS, factor or session authentication is seeded.
func TestPhoneOTPMFARecordMigrationPostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const schema = "phone_otp_mfa_sessions"
	install := func(source migrations.Source) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("native history", step.Name(), err)
			}
		}
	}
	for _, source := range []migrations.Source{
		MigrationSource{Schema: schema, Version: 1},
		CSRFMigrationSource{Schema: schema, Version: 2},
		OTPMigrationSource{Schema: schema, Version: 3},
		CredentialContinuationMigrationSource{Schema: schema, Version: 4},
		MagicLinkMigrationSource{Schema: schema, Version: 5},
		MFAMigrationSource{Schema: schema, Version: 6},
		PasswordMFAMigrationSource{Schema: schema, Version: 7},
		MFARecoveryMigrationSource{Schema: schema, Version: 8},
		MFAOTPRecordMigrationSource{Schema: schema, Version: 9},
	} {
		install(source)
	}
	record := phoneOTPMFARecordFixture(t, true)
	spec, _ := record.Bindings()
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, spec.TenantID, spec.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO phone_otp_mfa_sessions.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,$4,'active',$5)`, spec.TenantID, spec.FamilyID, spec.UserID, fmt.Sprint(spec.FamilyVersion), spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	// write inserts one candidate row inside a rolled-back transaction.
	write := func(payload []byte, expires string) error {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		_, err = tx.Exec(ctx, `INSERT INTO phone_otp_mfa_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10::jsonb)`, spec.TenantID, spec.SessionID, spec.UserID, spec.FamilyID, fmt.Sprint(spec.Version), fmt.Sprint(spec.FamilyVersion), int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expires, payload)
		return err
	}
	denied := func(err error) bool {
		var pg *pgconn.PgError
		return errors.As(err, &pg) && pg.Code == "23514"
	}
	mutate := func(payload []byte, change func(map[string]any)) []byte {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(payload, &m); err != nil {
			t.Fatal(err)
		}
		change(m)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, csrf := range []bool{false, true} {
		candidate := phoneOTPMFARecordFixture(t, csrf)
		payload, expires, err := encodeRecord(candidate)
		if err != nil {
			t.Fatal(err)
		}
		if err := write(payload, expires); !denied(err) {
			t.Fatal("old record checks admitted the new phone OTP MFA schema", err)
		}
	}
	install(PhoneOTPMFARecordMigrationSource{Schema: schema, Version: 10, PreviousConstraint: "session_record_binding_v9"})
	for _, csrf := range []bool{false, true} {
		candidate := phoneOTPMFARecordFixture(t, csrf)
		payload, expires, err := encodeRecord(candidate)
		if err != nil {
			t.Fatal(err)
		}
		if err := write(payload, expires); err != nil {
			t.Fatal("migrated checks rejected exact phone OTP MFA provenance", csrf, err)
		}
		for name, change := range map[string]func(map[string]any){
			"email-primary":   func(m map[string]any) { m["OTP"].(map[string]any)["IdentifierKind"] = "email" },
			"otp-factor":      func(m map[string]any) { m["MFA"].(map[string]any)["Method"] = "otp" },
			"foreign-primary": func(m map[string]any) { m["MFA"].(map[string]any)["PrimaryCommandID"] = "BwcHBwcHBwcHBwcHBwcHBw" },
			"factor-outlives": func(m map[string]any) {
				until, err := time.Parse(storedTimeLayout, m["OTP"].(map[string]any)["ValidUntil"].(string))
				if err != nil {
					t.Fatal(err)
				}
				m["MFA"].(map[string]any)["ValidUntil"] = until.Add(time.Second).UTC().Format(storedTimeLayout)
			},
			"no-factor-authority": func(m map[string]any) {
				m["Authority"].(map[string]any)["Factor"].(map[string]any)["Present"] = false
			},
			"magic-link-kind": func(m map[string]any) { m["Authentication"].(map[string]any)["Kind"] = 4 },
			"dropped-otp":     func(m map[string]any) { delete(m, "OTP") },
		} {
			if err := write(mutate(payload, change), expires); !denied(err) {
				t.Fatal("migrated checks admitted malformed phone OTP MFA record", name, csrf, err)
			}
		}
	}
	// The single-factor OTP profile shares this row's identity and must keep
	// its original admission after cutover.
	legacy := otpRecordFixture(t, true)
	payload, expires, err := encodeRecord(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := write(payload, expires); err != nil {
		t.Fatal("cutover rejected the historical single-factor OTP profile", err)
	}
	var remaining int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid='phone_otp_mfa_sessions.sessions'::regclass AND conname IN ('session_record_binding_v9','session_credential_continuation_v6')`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("cutover retained predecessor checks", remaining, err)
	}
}

func TestSelectedSessionServiceAcceptsPhoneOTPMFAOnlyPostgres(t *testing.T) {
	_, pool, _ := anonymousSessionDatabase(t)
	c := MagicLinkAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	validation := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "service-a", Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}
	selected := SelectedSessionServiceConfig{Repository: Config{Schema: "phone_otp_mfa_sessions", MaximumDuration: time.Second}, Validation: validation, Admission: SelectedSessionAdmissionConfig{MFAPhoneOTP: &c}}
	if _, err := NewSelectedSessionService(pool, selected); err != nil {
		t.Fatal("phone OTP MFA-only selected reader rejected its own audience", err)
	}
	selected.Validation.Audience = "foreign"
	if _, err := NewSelectedSessionService(pool, selected); err == nil {
		t.Fatal("phone OTP MFA-only selected reader accepted a foreign audience")
	}
}

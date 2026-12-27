//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

const organizationMFAFactorSchema = "org_factor_sessions"

func organizationMFAFactorBase() []migrations.Source {
	const schema = organizationMFAFactorSchema
	return []migrations.Source{
		MigrationSource{Schema: schema, Version: 1}, CSRFMigrationSource{Schema: schema, Version: 2}, OTPMigrationSource{Schema: schema, Version: 3},
		CredentialContinuationMigrationSource{Schema: schema, Version: 4}, MagicLinkMigrationSource{Schema: schema, Version: 5}, MFAMigrationSource{Schema: schema, Version: 6},
		PasswordMFAMigrationSource{Schema: schema, Version: 7}, MFARecoveryMigrationSource{Schema: schema, Version: 8}, MFAOTPRecordMigrationSource{Schema: schema, Version: 9},
	}
}

// TestOrganizationMFAPasswordFactorRecordMigrationPostgres installs the
// record-constraint history up to OrganizationMFAPasswordRecordMigrationSource
// and proves that a password/OTP or password/security-key bearer record with a
// selected organization is refused before OrganizationMFAPasswordFactorRecord
// MigrationSource and admitted after its three stages, while a selected
// password/TOTP record stays admitted, a selected password/recovery-code record
// stays refused and the stored row is unchanged. The source refuses to expand
// before the organization MFA password pair exists.
func TestOrganizationMFAPasswordFactorRecordMigrationPostgres(t *testing.T) {
	const schema = organizationMFAFactorSchema
	for _, tc := range []struct {
		name               string
		beforeOrganization []migrations.Source
		organization       migrations.Source
		trustedDevice      bool
	}{
		{
			"after security key",
			append(organizationMFAFactorBase(), SecurityKeyMFARecordMigrationSource{Schema: schema, Version: 40, PreviousConstraint: "session_record_binding_v9"}),
			OrganizationMFAPasswordRecordMigrationSource{Schema: schema, Version: 60, PreviousConstraint: "session_record_binding_security_key_mfa_v1"},

			false,
		},
		{
			"after every record source",
			append(organizationMFAFactorBase(),
				PasskeyMFAMigrationSource{Schema: schema, Version: 10, PreviousConstraint: "session_record_binding_v9"},
				TrustedDeviceRecordMigrationSource{Schema: schema, Version: 20, PreviousConstraint: "session_record_binding_passkey_mfa_v1"},
				PasswordMFAMigrationSource{Schema: schema, Version: 30, PreviousConstraint: "session_record_binding_trusted_device_v1"},
				SecurityKeyMFARecordMigrationSource{Schema: schema, Version: 40, PreviousConstraint: "session_record_binding_password_mfa_v1"},
				PhoneOTPMFARecordMigrationSource{Schema: schema, Version: 50, PreviousConstraint: "session_record_binding_security_key_mfa_v1"},
			),
			OrganizationMFAPasswordRecordMigrationSource{Schema: schema, Version: 60, PreviousConstraint: "session_record_binding_phone_otp_mfa_v1"},
			true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, pool, _ := anonymousSessionDatabase(t)
			installClockLeadHistory(t, ctx, pool, tc.beforeOrganization)
			history, err := (OrganizationMFAPasswordFactorRecordMigrationSource{Schema: schema, Version: 100}).Load(ctx)
			if err != nil || len(history) != 3 {
				t.Fatal(err)
			}

			// Without the organization MFA password pair the guard refuses.
			missing := organizationMFAFactorConstraints(t, ctx, pool)
			if err := tryOrganizationMFAFactorStep(ctx, pool, history[0]); err == nil {
				t.Fatal("expansion ran without the organization MFA password pair")
			} else if denied, ok := errors.AsType[*pgconn.PgError](err); !ok || denied.Code != "P0002" {
				t.Fatal("expansion failed for another reason", err)
			}
			if after := organizationMFAFactorConstraints(t, ctx, pool); fmt.Sprint(after) != fmt.Sprint(missing) {
				t.Fatal("refused expansion changed the installed checks")
			}

			installClockLeadHistory(t, ctx, pool, []migrations.Source{tc.organization})
			seed := organizationMFAFactorWire(t, "totp", true)
			spec := seedOrganizationMFAFactorSession(t, ctx, pool, seed)
			retained := organizationMFAFactorRow(t, ctx, pool)
			probe := func(method string, selected, want bool) {
				t.Helper()
				w := organizationMFAFactorWire(t, method, selected)
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				_, err = tx.Exec(ctx, `UPDATE org_factor_sessions.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id=$3 AND session_id=$4`, w.payload, w.expires, spec.TenantID, spec.SessionID)
				if want && err != nil {
					t.Fatal("record check refused", method, selected, err)
				}
				if denied, ok := errors.AsType[*pgconn.PgError](err); !want && (!ok || denied.Code != "23514") {
					t.Fatal("record check admitted", method, selected, err)
				}
			}
			for _, method := range []string{"totp", "otp", "security-key", "recovery-code"} {
				probe(method, false, true)
			}
			probe("totp", true, true)
			for _, method := range []string{"otp", "security-key", "recovery-code"} {
				probe(method, true, false)
			}

			before := organizationMFAFactorConstraints(t, ctx, pool)
			if len(before) != 2 || !before[organizationMFAFactorPreviousRecord] || !before[organizationMFAFactorPreviousContinuation] {
				t.Fatal("unexpected installed checks", before)
			}
			for i, step := range history {
				runClockLeadStep(t, ctx, pool, step)
				if i < 2 {
					// The retained predecessor still refuses until cutover.
					probe("otp", true, false)
					probe("security-key", true, false)
				}
			}
			after := organizationMFAFactorConstraints(t, ctx, pool)
			if len(after) != 2 || !after[organizationMFAFactorRecord] || !after[organizationMFAFactorContinuation] {
				t.Fatal("predecessor pair not replaced by a validated organization MFA factor pair", after)
			}
			for _, method := range []string{"totp", "otp", "security-key"} {
				probe(method, true, true)
			}
			probe("recovery-code", true, false)
			for _, method := range []string{"totp", "otp", "security-key", "recovery-code"} {
				probe(method, false, true)
			}
			// After cutover a selected organization is admitted only on the
			// bearer record. Well-formed cookie records (the OTP and
			// security-key cookie schemas 20 and 24, with a real CSRF state)
			// and a well-formed trusted-device record are admitted unselected
			// and refused once only their organization authority is selected.
			write := func(name string, w organizationMFAFactorPayload, want bool) {
				t.Helper()
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				_, err = tx.Exec(ctx, `UPDATE org_factor_sessions.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id=$3 AND session_id=$4`, w.payload, w.expires, spec.TenantID, spec.SessionID)
				if want && err != nil {
					t.Fatal("record check refused the unselected control", name, err)
				}
				if denied, ok := errors.AsType[*pgconn.PgError](err); !want && (!ok || denied.Code != "23514") {
					t.Fatal("record check admitted a selected record", name, err)
				}
			}
			controlled := func(name string, record session.Session) {
				t.Helper()
				payload, expires, err := encodeRecord(record)
				if err != nil {
					t.Fatal(err)
				}
				write(name+"-unselected", organizationMFAFactorPayload{payload: payload, expires: expires}, true)
				write(name+"-selected", organizationMFAFactorSelected(t, record), false)
			}
			for _, method := range []string{"otp", "security-key"} {
				record, err := organizationMFAFactorRecordTransport(t, method, false, true)
				if err != nil {
					t.Fatal("session owner refused the cookie record", method, err)
				}
				controlled("cookie-"+method, record)
			}
			if tc.trustedDevice {
				controlled("trusted-device", organizationMFAFactorTrustedDevice(t))
			}
			if organizationMFAFactorRow(t, ctx, pool) != retained {
				t.Fatal("migration rewrote a stored record")
			}
		})
	}
}

type organizationMFAFactorPayload struct {
	payload []byte
	expires string
}

// organizationMFAFactorWire encodes a password/MFA bearer record completed
// with method, optionally with a selected organization. The session owner
// refuses a selected recovery-code record, so that one is the encoded
// unselected record with the selected TOTP record's authority, which differs
// only in its organization.
func organizationMFAFactorWire(t *testing.T, method string, selected bool) organizationMFAFactorPayload {
	t.Helper()
	if method == "recovery-code" && selected {
		recovery := organizationMFAFactorWire(t, method, false)
		totp := organizationMFAFactorWire(t, "totp", true)
		decode := func(b []byte) map[string]any {
			d := json.NewDecoder(bytes.NewReader(b))
			d.UseNumber()
			var out map[string]any
			if err := d.Decode(&out); err != nil {
				t.Fatal(err)
			}
			return out
		}
		record := decode(recovery.payload)
		record["Authority"] = decode(totp.payload)["Authority"]
		payload, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		return organizationMFAFactorPayload{payload: payload, expires: recovery.expires}
	}
	record, err := organizationMFAFactorRecordFixture(t, method, selected)
	if err != nil {
		t.Fatal("session owner refused", method, selected, err)
	}
	payload, expires, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	return organizationMFAFactorPayload{payload: payload, expires: expires}
}

func organizationMFAFactorRecordFixture(t *testing.T, method string, selected bool) (session.Session, error) {
	t.Helper()
	return organizationMFAFactorRecordTransport(t, method, selected, false)
}

// organizationMFAFactorRecordTransport is organizationMFAFactorRecordFixture
// for a bearer record or, with csrf, the well-formed cookie record of the
// same password/MFA completion.
func organizationMFAFactorRecordTransport(t *testing.T, method string, selected, csrf bool) (session.Session, error) {
	t.Helper()
	base := method
	if method == "security-key" {
		base = "totp"
	}
	_, record := mfaCompletionMappingMethod(t, csrf, true, base)
	s, err := record.Bindings()
	if err != nil {
		return session.Session{}, err
	}
	m, err := record.MFAAuthentication().Bindings()
	if err != nil {
		return session.Session{}, err
	}
	m.Method = method
	s.Authentication.Proof.IssuedAt = m.VerifiedAt
	s.Authentication.Proof.ExpiresAt = m.VerifiedAt.Add(10 * time.Minute)
	m.ValidUntil = m.VerifiedAt.Add(5 * time.Minute)
	if selected {
		vector, err := s.Authority.Bindings()
		if err != nil {
			return session.Session{}, err
		}
		vector.ActiveOrganizationID = "selected-mfa-a"
		vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization:owner-seam-mfa", Version: 4}}
		if s.Authority, err = session.NewAuthoritySnapshot(vector); err != nil {
			return session.Session{}, err
		}
	}
	factor, err := session.NewMFAAuthentication(m)
	if err != nil {
		return session.Session{}, err
	}
	if csrf {
		return session.NewSessionWithPasswordMFAAndCSRF(s, factor, record.CSRFState())
	}
	return session.NewSessionWithPasswordMFA(s, factor)
}

// organizationMFAFactorSelected copies only the selected bearer record's
// organization fields (Organization, ActiveOrganizationID) into an otherwise
// well-formed record's own authority, so the selection is the only
// difference from the unselected control.
func organizationMFAFactorSelected(t *testing.T, record session.Session) organizationMFAFactorPayload {
	t.Helper()
	payload, expires, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	var stored, selected map[string]json.RawMessage
	if err := json.Unmarshal(payload, &stored); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(organizationMFAFactorWire(t, "totp", true).payload, &selected); err != nil {
		t.Fatal(err)
	}
	var own, chosen map[string]json.RawMessage
	if err := json.Unmarshal(stored["Authority"], &own); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(selected["Authority"], &chosen); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"Organization", "ActiveOrganizationID"} {
		value, ok := chosen[field]
		if !ok || string(value) == string(own[field]) {
			t.Fatal("selected authority does not carry its own organization field", field)
		}
		own[field] = value
	}
	if stored["Authority"], err = json.Marshal(own); err != nil {
		t.Fatal(err)
	}
	// The selected authority equals the record's original authority apart
	// from Organization and ActiveOrganizationID, so no other difference can
	// cause the refusal.
	var original, swapped map[string]json.RawMessage
	if err := json.Unmarshal(organizationMFAFactorAuthority(t, record), &original); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(stored["Authority"], &swapped); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"Organization", "ActiveOrganizationID"} {
		delete(original, field)
		delete(swapped, field)
	}
	if len(original) != len(swapped) {
		t.Fatal("selected authority changed a field other than the organization")
	}
	for field, value := range original {
		if string(swapped[field]) != string(value) {
			t.Fatal("selected authority changed a field other than the organization", field)
		}
	}
	if payload, err = json.Marshal(stored); err != nil {
		t.Fatal(err)
	}
	return organizationMFAFactorPayload{payload: payload, expires: expires}
}

func seedOrganizationMFAFactorSession(t *testing.T, ctx context.Context, pool *database.Pool, seed organizationMFAFactorPayload) sessionSpecIDs {
	t.Helper()
	record, err := organizationMFAFactorRecordFixture(t, "totp", true)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := record.Bindings()
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, spec.TenantID, spec.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO org_factor_sessions.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,$4,'active',$5)`, spec.TenantID, spec.FamilyID, spec.UserID, fmt.Sprint(spec.FamilyVersion), spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO org_factor_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10::jsonb)`, spec.TenantID, spec.SessionID, spec.UserID, spec.FamilyID, fmt.Sprint(spec.Version), fmt.Sprint(spec.FamilyVersion), int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], seed.expires, seed.payload); err != nil {
		t.Fatal("seed selected password/TOTP record", err)
	}
	return sessionSpecIDs{TenantID: string(spec.TenantID), SessionID: spec.SessionID}
}

func tryOrganizationMFAFactorStep(ctx context.Context, pool *database.Pool, step migrations.Migration) error {
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// organizationMFAFactorConstraints maps each record-binding and continuation
// CHECK to whether it is validated.
func organizationMFAFactorConstraints(t *testing.T, ctx context.Context, pool *database.Pool) map[string]bool {
	t.Helper()
	rows, err := pool.Raw().Query(ctx, `SELECT conname, convalidated FROM pg_constraint WHERE conrelid='org_factor_sessions.sessions'::regclass AND contype='c' AND (conname LIKE 'session_record_binding_%' OR conname LIKE 'session_credential_continuation_%')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		var validated bool
		if err := rows.Scan(&name, &validated); err != nil {
			t.Fatal(err)
		}
		out[name] = validated
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return out
}

func organizationMFAFactorRow(t *testing.T, ctx context.Context, pool *database.Pool) string {
	t.Helper()
	var value string
	if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM org_factor_sessions.sessions`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

// organizationMFAFactorAuthority is a record's encoded authority as stored.
func organizationMFAFactorAuthority(t *testing.T, record session.Session) json.RawMessage {
	t.Helper()
	payload, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(payload, &stored); err != nil {
		t.Fatal(err)
	}
	return stored["Authority"]
}

// organizationMFAFactorTrustedDevice is the trusted-device record fixture at
// the stored row's session and family versions, so only its record kind and
// the selection differ from the seeded password/MFA row.
func organizationMFAFactorTrustedDevice(t *testing.T) session.Session {
	t.Helper()
	device := trustedDeviceRecordFixture(t, false)
	spec, err := device.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := organizationMFAFactorRecordFixture(t, "totp", true)
	if err != nil {
		t.Fatal(err)
	}
	row, err := seeded.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if spec.TenantID != row.TenantID || spec.UserID != row.UserID || spec.FamilyID != row.FamilyID || spec.SessionID != row.SessionID {
		t.Fatal("trusted-device fixture does not share the seeded session identity")
	}
	// The authority snapshot binds the session and family versions too, as
	// in password_mfa_migration_integration_test.
	spec.Version, spec.FamilyVersion = row.Version, row.FamilyVersion
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Session.Version, vector.SessionFamily.Version = row.Version, row.FamilyVersion
	if spec.Authority, err = session.NewAuthoritySnapshot(vector); err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithTrustedDevice(spec, device.TrustedDeviceAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return record
}

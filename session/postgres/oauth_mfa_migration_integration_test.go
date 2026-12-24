//go:build integration

package postgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

// Storage/migration oracle only, not OAuth or factor authentication. Real
// public session reconstruction and JSONB constraints are used over every
// earlier session record expansion, with and without the optional profiles.
func TestOAuthMFARecordMigrationPostgres(t *testing.T) {
	for _, optional := range []bool{false, true} {
		t.Run(fmt.Sprintf("passkey-device-security-key-%t", optional), func(t *testing.T) {
			ctx, pool, _ := anonymousSessionDatabase(t)
			const schema = "oauth_mfa_sessions"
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
			if optional {
				install(PasskeyMFAMigrationSource{Schema: schema, Version: 10, PreviousConstraint: "session_record_binding_v9"})
				install(TrustedDeviceRecordMigrationSource{Schema: schema, Version: 11, PreviousConstraint: "session_record_binding_passkey_mfa_v1"})
				install(SecurityKeyMFARecordMigrationSource{Schema: schema, Version: 12, PreviousConstraint: "session_record_binding_trusted_device_v1"})
			}
			_, original := mfaCompletionMappingProfile(t, true, true)
			spec, _ := original.Bindings()
			wire, expiry, err := encodeRecord(original)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, spec.TenantID, spec.UserID); err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Raw().Exec(ctx, `INSERT INTO oauth_mfa_sessions.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,$4,'active',$5)`, spec.TenantID, spec.FamilyID, spec.UserID, fmt.Sprint(spec.FamilyVersion), spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Raw().Exec(ctx, `INSERT INTO oauth_mfa_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10::jsonb)`, spec.TenantID, spec.SessionID, spec.UserID, spec.FamilyID, fmt.Sprint(spec.Version), fmt.Sprint(spec.FamilyVersion), int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, wire); err != nil {
				t.Fatal("seed populated password TOTP record", err)
			}
			snapshot := func() string {
				t.Helper()
				var value string
				if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM oauth_mfa_sessions.sessions`).Scan(&value); err != nil {
					t.Fatal(err)
				}
				return value
			}
			retained := snapshot()
			probe := func(name string, record session.Session, allowed bool) {
				t.Helper()
				payload, expires, err := encodeRecord(record)
				if err != nil {
					t.Fatal(err)
				}
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				_, err = tx.Exec(ctx, `UPDATE oauth_mfa_sessions.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id=$3 AND session_id=$4`, payload, expires, spec.TenantID, spec.SessionID)
				if !allowed {
					if denied, ok := errors.AsType[*pgconn.PgError](err); !ok || denied.Code != "23514" {
						t.Fatal(name, "accepted where it must be denied", err)
					}
					return
				}
				if err != nil {
					t.Fatal(name, "rejected", err)
				}
				var stored []byte
				if err = tx.QueryRow(ctx, `SELECT record::text FROM oauth_mfa_sessions.sessions`).Scan(&stored); err != nil {
					t.Fatal(err)
				}
				restored, err := decodeRecord(stored)
				if err != nil {
					t.Fatal(name, "did not reconstruct", err)
				}
				again, _, err := encodeRecord(restored)
				if err != nil || !bytes.Equal(again, payload) {
					t.Fatal(name, "changed in JSONB", err)
				}
			}
			legacy := map[string]session.Session{"password totp": original}
			for _, method := range []string{"otp", "recovery-code"} {
				_, record := mfaCompletionMappingMethod(t, true, true, method)
				legacy["password "+method] = record
			}
			oauthRecords := map[string]session.Session{}
			for _, method := range []string{"totp", "otp", "recovery-code", "security-key"} {
				for _, csrf := range []bool{false, true} {
					_, record := oauthMFAProjectionFixture(t, csrf, method)
					oauthRecords[fmt.Sprintf("oauth %s csrf=%t", method, csrf)] = record
				}
			}
			for name, record := range legacy {
				probe(name, record, true)
			}
			for name, record := range oauthRecords {
				probe(name, record, false)
			}
			if err := RequireOAuthMFASessionSchema(ctx, pool, schema); !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("readiness admitted OAuth MFA sessions before the expansion", err)
			}
			history, err := (OAuthMFAMigrationSource{Schema: schema, Version: 100, ValidationVersion: 101}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for stage, step := range history {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("OAuth MFA expansion", step.Name(), err)
				}
				if snapshot() != retained {
					t.Fatal("expansion rewrote the populated record")
				}
				var validated int
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid='oauth_mfa_sessions.sessions'::regclass AND conname IN('session_record_binding_oauth_mfa_v1','session_credential_continuation_oauth_mfa_v1') AND convalidated`).Scan(&validated); err != nil || validated != 2*stage {
					t.Fatal("unexpected validation state", stage, validated, err)
				}
				for name, record := range legacy {
					probe(name, record, true)
				}
				for name, record := range oauthRecords {
					probe(name, record, true)
				}
			}
			if err := RequireOAuthMFASessionSchema(ctx, pool, schema); err != nil {
				t.Fatal("readiness refused the installed OAuth MFA sessions", err)
			}
			// Hand-edited JSONB: neither primary can borrow the other's purpose
			// or method, even when the public constructors are bypassed.
			edit := func(record session.Session, change func(proof map[string]json.RawMessage)) []byte {
				t.Helper()
				payload, _, err := encodeRecord(record)
				if err != nil {
					t.Fatal(err)
				}
				var root, authentication, proof map[string]json.RawMessage
				if json.Unmarshal(payload, &root) != nil || json.Unmarshal(root["Authentication"], &authentication) != nil || json.Unmarshal(authentication["Proof"], &proof) != nil {
					t.Fatal("record JSON shape changed")
				}
				change(proof)
				if authentication["Proof"], err = json.Marshal(proof); err != nil {
					t.Fatal(err)
				}
				if root["Authentication"], err = json.Marshal(authentication); err != nil {
					t.Fatal(err)
				}
				out, err := json.Marshal(root)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			_, oauthRecord := oauthMFAProjectionFixture(t, true, "totp")
			// Control: the same edit harness with no change is accepted, so the
			// refusals below come from the edited field, not the harness.
			control := edit(oauthRecord, func(map[string]json.RawMessage) {})
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, controlExpiry, err := encodeRecord(oauthRecord)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `UPDATE oauth_mfa_sessions.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id=$3 AND session_id=$4`, control, controlExpiry, spec.TenantID, spec.SessionID); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("the unedited OAuth MFA record was refused through the edit harness", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			for name, payload := range map[string][]byte{
				"oauth record with the password purpose": edit(oauthRecord, func(p map[string]json.RawMessage) {
					p["Purpose"] = []byte(`"` + string(session.PasswordMFAPrimaryPurpose) + `"`)
				}),
				"password record with method oauth": edit(original, func(p map[string]json.RawMessage) { p["Method"] = []byte(`"oauth"`) }),
			} {
				_, err := pool.Raw().Exec(ctx, `UPDATE oauth_mfa_sessions.sessions SET record=$1::jsonb WHERE tenant_id=$2 AND session_id=$3`, payload, spec.TenantID, spec.SessionID)
				if denied, ok := errors.AsType[*pgconn.PgError](err); !ok || denied.Code != "23514" {
					t.Fatal(name, "was not refused by the record constraint", err)
				}
			}
			if _, err := pool.Raw().Exec(ctx, history[0].UpSQL()); err == nil {
				t.Fatal("a repeated expansion was accepted")
			}
			// Older fixed expansions fail on the renamed constraint rather than
			// rebuilding the predicate without the OAuth branch.
			older, err := (MFAOTPRecordMigrationSource{Schema: schema, Version: 102}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, older[0].UpSQL()); err == nil {
				t.Fatal("an older fixed expansion ran after the OAuth expansion")
			}
			if !optional {
				if _, err := (PasskeyMFAMigrationSource{Schema: schema, Version: 103, PreviousConstraint: oauthMFARecordConstraint}).Load(ctx); err == nil {
					t.Fatal("a later predicate expansion accepted the OAuth constraint as its predecessor")
				}
			}
		})
	}
}

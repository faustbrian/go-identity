//go:build integration

package postgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// Storage/migration oracle only, not password or factor authentication. Real
// public session reconstruction, JSONB constraints and migration Runner are used;
// no cookie, capability, assertion verifier or authenticated session is seeded.
func TestSecurityKeyMFARecordMigrationPostgres(t *testing.T) {
	for _, optional := range []bool{false, true} {
		t.Run(fmt.Sprintf("retained-passkey-and-device-%t", optional), func(t *testing.T) {
			ctx, pool, _ := anonymousSessionDatabase(t)
			const schema = "security_key_sessions"
			install := func(source migrations.Source) {
				t.Helper()
				history, err := source.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range history {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if _, err = tx.Exec(ctx, step.UpSQL()); err != nil {
						_ = tx.Rollback(ctx)
						t.Fatal("original native history", step.Name(), err)
					}
					if err = tx.Commit(ctx); err != nil {
						t.Fatal(err)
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
			previous, priorContinuation := "session_record_binding_v9", "session_credential_continuation_v6"
			if optional {
				install(PasskeyMFAMigrationSource{Schema: schema, Version: 10, PreviousConstraint: previous})
				install(TrustedDeviceRecordMigrationSource{Schema: schema, Version: 11, PreviousConstraint: "session_record_binding_passkey_mfa_v1"})
				previous, priorContinuation = "session_record_binding_trusted_device_v1", "session_credential_continuation_trusted_device_v1"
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
			if _, err = pool.Raw().Exec(ctx, `INSERT INTO security_key_sessions.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,$4,'active',$5)`, spec.TenantID, spec.FamilyID, spec.UserID, fmt.Sprint(spec.FamilyVersion), spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Raw().Exec(ctx, `INSERT INTO security_key_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10::jsonb)`, spec.TenantID, spec.SessionID, spec.UserID, spec.FamilyID, fmt.Sprint(spec.Version), fmt.Sprint(spec.FamilyVersion), int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, wire); err != nil {
				t.Fatal("seed original populated TOTP record", err)
			}
			snapshot := func() string {
				t.Helper()
				var value string
				if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM security_key_sessions.sessions`).Scan(&value); err != nil {
					t.Fatal(err)
				}
				return value
			}
			retained := snapshot()
			probe := func(record session.Session, allowed bool) {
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
				_, err = tx.Exec(ctx, `UPDATE security_key_sessions.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id=$3 AND session_id=$4`, payload, expires, spec.TenantID, spec.SessionID)
				if !allowed {
					denied, ok := errors.AsType[*pgconn.PgError](err)
					if !ok || denied.Code != "23514" {
						t.Fatal("old native check did not deny new security-key profile", err)
					}
					return
				}
				if err != nil {
					t.Fatal("native record schema rejected exact complete provenance", err)
				}
				var stored []byte
				if err = tx.QueryRow(ctx, `SELECT record::text FROM security_key_sessions.sessions`).Scan(&stored); err != nil {
					t.Fatal(err)
				}
				restored, err := decodeRecord(stored)
				if err != nil {
					t.Fatal("JSONB storage did not reconstruct selected record", err)
				}
				again, _, err := encodeRecord(restored)
				if err != nil || !bytes.Equal(again, payload) {
					t.Fatal("native JSONB changed original session metadata", err)
				}
			}
			legacy := []session.Session{original}
			for _, method := range []string{"otp", "recovery-code"} {
				_, record := mfaCompletionMappingMethod(t, true, true, method)
				legacy = append(legacy, record)
			}
			if optional {
				_, passkey := passkeyMFAProjectionFixture(t, true)
				device := trustedDeviceRecordFixture(t, true)
				deviceSpec, _ := device.Bindings()
				deviceSpec.Version, deviceSpec.FamilyVersion = spec.Version, spec.FamilyVersion
				vector, _ := deviceSpec.Authority.Bindings()
				vector.Session.Version, vector.SessionFamily.Version = spec.Version, spec.FamilyVersion
				deviceSpec.Authority, err = session.NewAuthoritySnapshot(vector)
				if err != nil {
					t.Fatal(err)
				}
				csrf, _ := device.CSRFState().Bindings()
				csrf.Binding.SessionVersion = spec.Version
				state, err := session.NewCSRFState(csrf)
				if err != nil {
					t.Fatal(err)
				}
				device, err = session.NewSessionWithTrustedDeviceAndCSRF(deviceSpec, device.TrustedDeviceAuthentication(), state)
				if err != nil {
					t.Fatal(err)
				}
				legacy = append(legacy, passkey, device)
			}
			for _, record := range legacy {
				probe(record, true)
			}
			for _, csrf := range []bool{false, true} {
				probe(securityKeyRecordFixture(t, csrf), false)
			}
			db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
			defer db.Close()
			backend, err := migrationdb.New(db)
			if err != nil {
				t.Fatal(err)
			}
			history, err := (SecurityKeyMFARecordMigrationSource{Schema: schema, Version: 100, PreviousConstraint: previous}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for stage, step := range history {
				runner, err := migrations.NewRunner(fixtureSource(history[:stage+1]), backend)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = runner.Up(ctx); err != nil {
					t.Fatal("actual native migration Runner", step.Name(), err)
				}
				if snapshot() != retained {
					t.Fatal("staged extension rewrote populated legacy record")
				}
				var oldChecks, validated int
				if err = pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid='security_key_sessions.sessions'::regclass AND conname=ANY($1::text[])`, []string{previous, priorContinuation}).Scan(&oldChecks); err != nil {
					t.Fatal(err)
				}
				wantOld, wantValidated := 2, 0
				if stage > 0 {
					wantValidated = 2
				}
				if stage == 2 {
					wantOld = 0
				}
				if err = pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid='security_key_sessions.sessions'::regclass AND conname IN('session_record_binding_security_key_mfa_v1','session_credential_continuation_security_key_mfa_v1') AND convalidated`).Scan(&validated); err != nil || oldChecks != wantOld || validated != wantValidated {
					t.Fatal("migration did not retain original checks until separate validated cutover", stage, oldChecks, validated, err)
				}
				for _, record := range legacy {
					probe(record, true)
				}
				for _, csrf := range []bool{false, true} {
					probe(securityKeyRecordFixture(t, csrf), stage == 2)
				}
			}
			// The native session timeline is nanosecond text, not timestamptz.
			// These valid instants share one PostgreSQL-rounded microsecond.
			nano := securityKeyRecordFixture(t, true)
			n, _ := nano.Bindings()
			factor, _ := nano.MFAAuthentication().Bindings()
			at := n.IssuedAt.Truncate(time.Second)
			factor.VerifiedAt, factor.ValidUntil = at.Add(100*time.Nanosecond), at.Add(300*time.Nanosecond)
			n.IssuedAt, n.LastActivityAt = at.Add(200*time.Nanosecond), at.Add(200*time.Nanosecond)
			metadata, err := session.NewMFAAuthentication(factor)
			if err != nil {
				t.Fatal(err)
			}
			nano, err = session.NewSessionWithPasswordMFAAndCSRF(n, metadata, nano.CSRFState())
			if err != nil {
				t.Fatal("submicrosecond fixture is not valid public session metadata", err)
			}
			probe(nano, true)
			for _, change := range []func(map[string]json.RawMessage){
				func(record map[string]json.RawMessage) { record["Schema"] = []byte("12") },
				func(record map[string]json.RawMessage) { record["Extra"] = []byte("true") },
				func(record map[string]json.RawMessage) {
					var factor map[string]json.RawMessage
					if err := json.Unmarshal(record["MFA"], &factor); err != nil {
						t.Fatal(err)
					}
					factor["Method"] = []byte(`"totp"`)
					record["MFA"], err = json.Marshal(factor)
					if err != nil {
						t.Fatal(err)
					}
				},
			} {
				payload, _, err := encodeRecord(securityKeyRecordFixture(t, true))
				if err != nil {
					t.Fatal(err)
				}
				var changed map[string]json.RawMessage
				if err = json.Unmarshal(payload, &changed); err != nil {
					t.Fatal(err)
				}
				change(changed)
				payload, err = json.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
				_, err = pool.Raw().Exec(ctx, `UPDATE security_key_sessions.sessions SET record=$1::jsonb WHERE tenant_id=$2 AND session_id=$3`, payload, spec.TenantID, spec.SessionID)
				if denied, ok := errors.AsType[*pgconn.PgError](err); !ok || denied.Code != "23514" {
					t.Fatal("closed native security-key record accepted mixed schema, method or extra fields", err)
				}
			}
			runner, err := migrations.NewRunner(fixtureSource(history), backend)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = runner.Up(ctx); err != nil || snapshot() != retained {
				t.Fatal("migration replay changed legacy rows", err)
			}
			var rows int
			if err = pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.migrations WHERE NOT dirty AND finished_at IS NOT NULL AND version BETWEEN 100 AND 102`).Scan(&rows); err != nil || rows != 3 {
				t.Fatal("Runner did not record exactly three immutable native stages", rows, err)
			}
		})
	}
}

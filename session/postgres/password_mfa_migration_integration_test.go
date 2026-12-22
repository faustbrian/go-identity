//go:build integration

package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// Storage/migration oracle only. Each case turns on passkey MFA or
// trusted-device records over the v6 history first, then password MFA through
// the real migration Runner, against populated rows and the real JSONB checks.
func TestPasswordMFAMigrationAfterReplacedRecordPostgres(t *testing.T) {
	for _, tc := range []struct {
		name                string
		passkey, device     bool
		previous, priorCont string
	}{
		{"passkey-mfa", true, false, "session_record_binding_passkey_mfa_v1", "session_credential_continuation_passkey_mfa_v1"},
		{"trusted-device", false, true, "session_record_binding_trusted_device_v1", "session_credential_continuation_trusted_device_v1"},
		{"passkey-then-trusted-device", true, true, "session_record_binding_trusted_device_v1", "session_credential_continuation_trusted_device_v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, pool, _ := anonymousSessionDatabase(t)
			const schema = "password_mfa_sessions"
			install := func(source migrations.Source) {
				t.Helper()
				history, err := source.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range history {
					if _, err = pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
						t.Fatal("original native history", step.Name(), err)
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
			} {
				install(source)
			}
			recordCheck := "session_record_binding_v6"
			if tc.passkey {
				install(PasskeyMFAMigrationSource{Schema: schema, Version: 10, PreviousConstraint: recordCheck})
				recordCheck = "session_record_binding_passkey_mfa_v1"
			}
			if tc.device {
				install(TrustedDeviceRecordMigrationSource{Schema: schema, Version: 11, PreviousConstraint: recordCheck})
			}
			// A magic-link TOTP row is valid on every predecessor history.
			_, original := mfaCompletionMappingProfile(t, true, false)
			spec, _ := original.Bindings()
			wire, expiry, err := encodeRecord(original)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, spec.TenantID, spec.UserID); err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Raw().Exec(ctx, `INSERT INTO password_mfa_sessions.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,$4,'active',$5)`, spec.TenantID, spec.FamilyID, spec.UserID, fmt.Sprint(spec.FamilyVersion), spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Raw().Exec(ctx, `INSERT INTO password_mfa_sessions.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10::jsonb)`, spec.TenantID, spec.SessionID, spec.UserID, spec.FamilyID, fmt.Sprint(spec.Version), fmt.Sprint(spec.FamilyVersion), int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, wire); err != nil {
				t.Fatal("seed populated magic-link TOTP record", err)
			}
			snapshot := func() string {
				t.Helper()
				var value string
				if err := pool.Raw().QueryRow(ctx, `SELECT record::text FROM password_mfa_sessions.sessions`).Scan(&value); err != nil {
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
				_, err = tx.Exec(ctx, `UPDATE password_mfa_sessions.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id=$3 AND session_id=$4`, payload, expires, spec.TenantID, spec.SessionID)
				if allowed && err != nil {
					t.Fatal("record check rejected a valid record", err)
				}
				if !allowed {
					if denied, ok := errors.AsType[*pgconn.PgError](err); !ok || denied.Code != "23514" {
						t.Fatal("record check admitted a password MFA record before its migration", err)
					}
				}
			}
			// refuse expects 23514 for base changed by change, in a rolled-back
			// transaction so later probes start from the retained row.
			refuse := func(what string, base session.Session, change func(map[string]any)) {
				t.Helper()
				payload, _, err := encodeRecord(base)
				if err != nil {
					t.Fatal(err)
				}
				var record map[string]any
				if err = json.Unmarshal(payload, &record); err != nil {
					t.Fatal(err)
				}
				change(record)
				if payload, err = json.Marshal(record); err != nil {
					t.Fatal(err)
				}
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				_, err = tx.Exec(ctx, `UPDATE password_mfa_sessions.sessions SET record=$1::jsonb WHERE tenant_id=$2 AND session_id=$3`, payload, spec.TenantID, spec.SessionID)
				if denied, ok := errors.AsType[*pgconn.PgError](err); !ok || denied.Code != "23514" {
					t.Fatal("record check admitted a malformed record", what, err)
				}
			}
			// guard runs sql after setup in a rolled-back transaction and
			// expects the staged migration to refuse with 55000.
			guard := func(what, setup, sql string) {
				t.Helper()
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				if setup != "" {
					if _, err = tx.Exec(ctx, setup); err != nil {
						t.Fatal(what, err)
					}
				}
				_, err = tx.Exec(ctx, sql)
				if denied, ok := errors.AsType[*pgconn.PgError](err); !ok || denied.Code != "55000" {
					t.Fatal("password MFA migration did not refuse", what, err)
				}
			}
			retainedRecords := []session.Session{original}
			if tc.passkey {
				_, passkey := passkeyMFAProjectionFixture(t, true)
				retainedRecords = append(retainedRecords, passkey)
			}
			if tc.device {
				retainedRecords = append(retainedRecords, alignedTrustedDeviceRecord(t, spec))
			}
			var passwords []session.Session
			for _, csrf := range []bool{false, true} {
				_, record := mfaCompletionMappingProfile(t, csrf, true)
				passwords = append(passwords, record)
			}
			for _, record := range retainedRecords {
				probe(record, true)
			}
			for _, record := range passwords {
				probe(record, false)
			}

			// A predecessor name that is not installed fails closed.
			wrong := "session_record_binding_passkey_mfa_v1"
			if tc.previous == wrong {
				wrong = "session_record_binding_trusted_device_v1"
			}
			mismatch, err := (PasswordMFAMigrationSource{Schema: schema, Version: 90, PreviousConstraint: wrong}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = pool.Raw().Exec(ctx, mismatch[0].UpSQL())
			if denied, ok := errors.AsType[*pgconn.PgError](err); !ok || denied.Code != "55000" {
				t.Fatal("password MFA migration accepted a predecessor that is not installed", err)
			}

			db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
			defer db.Close()
			backend, err := migrationdb.New(db)
			if err != nil {
				t.Fatal(err)
			}
			history, err := (PasswordMFAMigrationSource{Schema: schema, Version: 100, PreviousConstraint: tc.previous}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			count := func(query string, names []string) int {
				t.Helper()
				var n int
				if err := pool.Raw().QueryRow(ctx, query, names).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			const present = `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid='password_mfa_sessions.sessions'::regclass AND conname=ANY($1::text[])`
			const validated = present + ` AND convalidated`
			successors := []string{"session_record_binding_password_mfa_v1", "session_credential_continuation_password_mfa_v1"}
			for stage, step := range history {
				runner, err := migrations.NewRunner(fixtureSource(history[:stage+1]), backend)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = runner.Up(ctx); err != nil {
					t.Fatal("password MFA migration failed after its predecessor", step.Name(), err)
				}
				if snapshot() != retained {
					t.Fatal("password MFA migration rewrote a populated record", step.Name())
				}
				wantOld, wantValidated := 2, 0
				if stage > 0 {
					wantValidated = 2
				}
				if stage == 2 {
					wantOld = 0
				}
				if old, done := count(present, []string{tc.previous, tc.priorCont}), count(validated, successors); old != wantOld || done != wantValidated || count(present, successors) != 2 {
					t.Fatal("password MFA migration did not keep its predecessor checks until a separate validated cutover", step.Name(), old, done)
				}
				for _, record := range retainedRecords {
					probe(record, true)
				}
				for _, record := range passwords {
					probe(record, stage == 2)
				}
				// Non-password records the continuation check alone would admit
				// stay refused: the record predecessor, not its continuation,
				// carries their rules.
				refuse("legacy factor method", original, func(r map[string]any) { r["MFA"].(map[string]any)["Method"] = "bogus" })
				refuse("legacy tenant", original, func(r map[string]any) { r["TenantID"] = "other-tenant" })
				if stage == 0 {
					guard("cutover before validation", "", history[2].UpSQL())
					guard("validation of a recommented check", `COMMENT ON CONSTRAINT session_record_binding_password_mfa_v1 ON password_mfa_sessions.sessions IS 'x'`, history[1].UpSQL())
					guard("validation after the predecessor changed", "ALTER TABLE password_mfa_sessions.sessions DROP CONSTRAINT "+tc.previous+";\nALTER TABLE password_mfa_sessions.sessions ADD CONSTRAINT "+tc.previous+" CHECK (record IS NOT NULL)", history[1].UpSQL())
				}
			}

			// The installed checks still refuse malformed password MFA records.
			proof := func(r map[string]any) map[string]any {
				return r["Authentication"].(map[string]any)["Proof"].(map[string]any)
			}
			for name, change := range map[string]func(map[string]any){
				"method":    func(r map[string]any) { proof(r)["Method"] = "otp" },
				"assurance": func(r map[string]any) { proof(r)["Assurance"] = 3 },
				// A missing field makes the branch NULL; only IS TRUE refuses it.
				"assurance-missing": func(r map[string]any) { delete(proof(r), "Assurance") },
				"continuation": func(r map[string]any) {
					r["Continuation"] = map[string]any{"CommandID": "CQkJCQkJCQkJCQkJCQkJCQ", "BeforeAuthorityVersion": 1, "BeforeCredentialVersion": 1}
				},
				"trusted-device": func(r map[string]any) { r["TrustedDevice"] = map[string]any{} },
			} {
				refuse(name, passwords[1], change)
			}
			runner, err := migrations.NewRunner(fixtureSource(history), backend)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = runner.Up(ctx); err != nil || snapshot() != retained {
				t.Fatal("password MFA migration replay changed state", err)
			}
			var rows int
			if err = pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.migrations WHERE NOT dirty AND finished_at IS NOT NULL AND version BETWEEN 100 AND 102`).Scan(&rows); err != nil || rows != 3 {
				t.Fatal("password MFA migration ledger is not exactly three clean stages", rows, err)
			}
		})
	}
}

// The staged path reads only validated predecessors and only advances a
// replacement whose ownership comment still binds it to that predecessor.
func TestPasswordMFAMigrationRefusesUnownedChecksPostgres(t *testing.T) {
	const schema = "password_mfa_owned"
	// setup installs v6 and passkey MFA, runs prepare, and loads the password
	// MFA history over previous.
	setup := func(t *testing.T, previous string, prepare func(exec func(string) error)) (func(string) error, []migrations.Migration) {
		t.Helper()
		ctx, pool, _ := anonymousSessionDatabase(t)
		exec := func(sql string) error {
			_, err := pool.Raw().Exec(ctx, sql)
			return err
		}
		install := func(source migrations.Source) {
			t.Helper()
			history, err := source.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range history {
				if err = exec(step.UpSQL()); err != nil {
					t.Fatal("original native history", step.Name(), err)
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
			PasskeyMFAMigrationSource{Schema: schema, Version: 10, PreviousConstraint: "session_record_binding_v6"},
		} {
			install(source)
		}
		if prepare != nil {
			prepare(exec)
		}
		history, err := (PasswordMFAMigrationSource{Schema: schema, Version: 100, PreviousConstraint: previous}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return exec, history
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	refused := func(t *testing.T, err error, what string) {
		t.Helper()
		if denied, ok := errors.AsType[*pgconn.PgError](err); !ok || denied.Code != "55000" {
			t.Fatal("password MFA migration did not refuse", what, err)
		}
	}
	t.Run("replaced-replacement", func(t *testing.T) {
		exec, history := setup(t, "session_record_binding_passkey_mfa_v1", nil)
		must(t, exec(history[0].UpSQL()))
		// A same-named check without the expansion's comment is not owned.
		must(t, exec(`ALTER TABLE password_mfa_owned.sessions DROP CONSTRAINT session_record_binding_password_mfa_v1;
ALTER TABLE password_mfa_owned.sessions ADD CONSTRAINT session_record_binding_password_mfa_v1 CHECK (true) NOT VALID;`))
		refused(t, exec(history[1].UpSQL()), "validation of a replaced check")
		refused(t, exec(history[2].UpSQL()), "cutover of a replaced check")
	})
	t.Run("unvalidated-record-predecessor", func(t *testing.T) {
		exec, history := setup(t, "session_record_binding_passkey_mfa_v1", func(exec func(string) error) {
			must(t, exec(`DO $reinstall$
DECLARE predicate text;
BEGIN
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO predicate FROM pg_catalog.pg_constraint
 WHERE conrelid='password_mfa_owned.sessions'::regclass AND conname='session_record_binding_passkey_mfa_v1';
 ALTER TABLE password_mfa_owned.sessions DROP CONSTRAINT session_record_binding_passkey_mfa_v1;
 EXECUTE pg_catalog.format('ALTER TABLE password_mfa_owned.sessions ADD CONSTRAINT session_record_binding_passkey_mfa_v1 CHECK (%s) NOT VALID',predicate);
END
$reinstall$;`))
		})
		refused(t, exec(history[0].UpSQL()), "expansion over an unvalidated predecessor")
	})
	t.Run("trusted-device-expanded-only", func(t *testing.T) {
		exec, history := setup(t, "session_record_binding_trusted_device_v1", func(exec func(string) error) {
			device, err := (TrustedDeviceRecordMigrationSource{Schema: schema, Version: 11, PreviousConstraint: "session_record_binding_passkey_mfa_v1"}).Load(t.Context())
			must(t, err)
			must(t, exec(device[0].UpSQL()))
		})
		refused(t, exec(history[0].UpSQL()), "expansion over a trusted-device check that was never validated")
	})
	t.Run("continuation-predecessor-missing", func(t *testing.T) {
		exec, history := setup(t, "session_record_binding_passkey_mfa_v1", func(exec func(string) error) {
			must(t, exec(`ALTER TABLE password_mfa_owned.sessions DROP CONSTRAINT session_credential_continuation_passkey_mfa_v1`))
		})
		refused(t, exec(history[0].UpSQL()), "expansion without its continuation predecessor")
	})
}

// alignedTrustedDeviceRecord binds the trusted-device fixture to the seeded
// session and family versions, as the security-key migration test does.
func alignedTrustedDeviceRecord(t *testing.T, spec session.SessionSpec) session.Session {
	t.Helper()
	device := trustedDeviceRecordFixture(t, true)
	deviceSpec, _ := device.Bindings()
	deviceSpec.Version, deviceSpec.FamilyVersion = spec.Version, spec.FamilyVersion
	vector, _ := deviceSpec.Authority.Bindings()
	vector.Session.Version, vector.SessionFamily.Version = spec.Version, spec.FamilyVersion
	var err error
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
	return device
}

//go:build integration

package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func userAnonymizeTOTPVerificationHistory() migrations.Source {
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	return UserAnonymizeTOTPVerificationErasureMigrationSource{Base: FactorManagementMigrationSource{Base: FactorVerificationMigrationSource{Base: base, Version: 5}, Version: 6}, Version: 7}
}

// This storage witness starts with actual native foreign keys and signed test
// evidence. It does not fabricate kernel anonymization admission.
func TestUserAnonymizeTOTPVerificationTerminalMaterialAbsence(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeTOTPVerificationHistory())
	user, command := f.prepare(t, "identity.password.signup")
	id := insertUserAnonymizeTOTPVerification(t, f, user, command)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(f.ctx, `UPDATE identity_mfa.factor_verifications SET record=NULL WHERE proof_id=$1`, id); err != nil {
		t.Fatal("terminal signed material absence must preserve the native issuance row", err)
	}
	var absent bool
	if err := tx.QueryRow(f.ctx, `SELECT record IS NULL FROM identity_mfa.factor_verifications WHERE proof_id=$1`, id).Scan(&absent); err != nil || !absent {
		t.Fatal("signed verification material survived disposal", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	source, err := NewFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := source.Reauthentication(f.ctx, auth.ProofID(id)); !errors.Is(err, auth.ErrInvalidProof) || !reflect.DeepEqual(got, auth.SignedReauthenticationRecord{}) {
		t.Fatal("fresh source disclosed disposed proof or treated absence as corruption", err)
	}
	for _, mutation := range []string{
		`UPDATE identity_mfa.factor_verifications SET record=decode('01','hex') WHERE proof_id=$1`,
		`UPDATE identity_mfa.factor_verifications SET enrollment_version=3 WHERE proof_id=$1`,
		`UPDATE identity_mfa.factor_verifications SET used_at=now() WHERE proof_id=$1`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, mutation, id); err == nil {
			t.Fatal("disposed original material or history could be changed")
		}
	}
}

func TestUserAnonymizeTOTPVerificationPageStorage(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeTOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	var ids []string
	for i := 0; i < 7; i++ {
		ids = append(ids, insertUserAnonymizeTOTPVerification(t, f, user, signup))
	}
	other, otherSignup := f.prepare(t, "identity.password.signup")
	foreign := insertUserAnonymizeTOTPVerification(t, f, other, otherSignup)
	used := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.mfa.recovery-regenerate")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_verifications SET used_command_id=$2,used_purpose='identity.mfa.recovery-regenerate',used_at='2026-01-01T00:02:00Z' WHERE proof_id=$1`, ids[0], used); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_verifications SET record=NULL WHERE proof_id=$1`, ids[1]); err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}
	source, err := NewFactorVerificationSource(f.pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := source.Reauthentication(f.ctx, auth.ProofID(ids[0])); err != nil || got.CredentialID != ids[0] || len(got.Signature) != ed25519.SignatureSize {
		t.Fatal("original consumed proof was not available before disposal", err)
	}
	snapshot := func(tx pgx.Tx, material bool) []string {
		t.Helper()
		query := `SELECT (to_jsonb(v)-'record')::text FROM identity_mfa.factor_verifications v ORDER BY proof_id`
		if material {
			query = `SELECT to_jsonb(v)::text FROM identity_mfa.factor_verifications v ORDER BY proof_id`
		}
		rows, err := tx.Query(f.ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		values, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return values
	}
	run := func(commit bool) {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		history := snapshot(tx, false)
		var cursor string
		var examined, erased int
		for i := 0; i < 4; i++ {
			page, err := eraseUserAnonymizeTOTPVerificationPage(f.ctx, tx, scope, UserAnonymizeTOTPVerificationPage{AfterProofID: cursor, Limit: 2}, userAnonymizeTOTPVerificationKeys())
			if err != nil || page.Held || page.Examined < 1 || page.Examined > 2 || page.NextProofID <= cursor {
				t.Fatal("bounded target page did not preserve ordered traversal", page, err)
			}
			examined, erased, cursor = examined+int(page.Examined), erased+int(page.Erased), page.NextProofID
			if !page.More {
				break
			}
		}
		if examined != 7 || erased != 6 || !reflect.DeepEqual(history, snapshot(tx, false)) {
			t.Fatal("disposal changed retained original history or selected the wrong cohort", examined, erased)
		}
		empty, err := eraseUserAnonymizeTOTPVerificationPage(f.ctx, tx, scope, UserAnonymizeTOTPVerificationPage{AfterProofID: cursor, Limit: 2}, userAnonymizeTOTPVerificationKeys())
		if err != nil || empty != (UserAnonymizeTOTPVerificationPageResult{}) {
			t.Fatal("empty tail did not terminate without a cursor", err)
		}
		cleared := snapshot(tx, true)
		replay, err := eraseUserAnonymizeTOTPVerificationPage(f.ctx, tx, scope, UserAnonymizeTOTPVerificationPage{Limit: 64}, userAnonymizeTOTPVerificationKeys())
		if err != nil || replay.Examined != 7 || replay.Erased != 0 || !reflect.DeepEqual(cleared, snapshot(tx, true)) {
			t.Fatal("replay rewrote disposed history", err)
		}
		if commit {
			err = tx.Commit(f.ctx)
		} else {
			err = tx.Rollback(f.ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	run(false)
	if _, err := source.Reauthentication(f.ctx, auth.ProofID(ids[0])); err != nil {
		t.Fatal("caller rollback did not preserve original signed material", err)
	}
	run(true)
	// Treat the commit acknowledgement as lost: reconnect and retry from the
	// original cursor, proving durable reconciliation rather than an error flag.
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	page, err := eraseUserAnonymizeTOTPVerificationPage(f.ctx, tx, scope, UserAnonymizeTOTPVerificationPage{Limit: 64}, userAnonymizeTOTPVerificationKeys())
	if err != nil || page.Examined != 7 || page.Erased != 0 || page.More {
		t.Fatal("durable disposal could not reconcile after lost acknowledgement", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		fresh, err := NewFactorVerificationSource(f.pool, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := fresh.Reauthentication(f.ctx, auth.ProofID(id)); !errors.Is(err, auth.ErrInvalidProof) || !reflect.DeepEqual(got, auth.SignedReauthenticationRecord{}) {
			t.Fatal("fresh proof lookup returned disposed signed evidence", err)
		}
	}
	if got, err := source.Reauthentication(f.ctx, auth.ProofID(foreign)); err != nil || got.CredentialID != foreign {
		t.Fatal("target disposal changed another subject's original proof", err)
	}
}

func TestUserAnonymizeTOTPVerificationDisposedHistoryCannotBeRemoved(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeTOTPVerificationHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	id := insertUserAnonymizeTOTPVerification(t, f, user, signup)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_verifications SET record=NULL WHERE proof_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct{ name, statement string }{
		{"delete", `DELETE FROM identity_mfa.factor_verifications WHERE proof_id=$1`},
		{"truncate", `TRUNCATE identity_mfa.factor_verifications CASCADE`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			args := []any{id}
			if variant.name == "truncate" {
				args = nil
			}
			_, err = tx.Exec(f.ctx, variant.statement, args...)
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "mfa_totp_verification_erasure_guard" {
				t.Fatal("retained disposed verification history did not fail its native removal guard", err)
			}
		})
	}
	var present bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM identity_mfa.factor_verifications WHERE proof_id=$1 AND record IS NULL)`, id).Scan(&present); err != nil || !present {
		t.Fatal("failed removal lost retained original history", err)
	}
}

func insertUserAnonymizeTOTPVerification(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, user string, signup []byte) string {
	t.Helper()
	command := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.mfa.totp-verify")
	id := base64.RawURLEncoding.EncodeToString(command)
	enrollment := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.mfa.enable")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,1,$2,'identity.password.signup') ON CONFLICT DO NOTHING`, user, signup); err != nil {
		t.Fatal("insert native factor authority", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,label,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 VALUES('tenant-a',$1,$3,2,2,1,'SHA1',6,30,1,'synthetic issuer',decode('01','hex'),1,'synthetic label',$2,'identity.mfa.enable',
 '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz,'2026-01-01T00:01:00Z'::timestamptz)`, user, enrollment, id); err != nil {
		t.Fatal("insert native active factor", err)
	}
	r := factorVerificationFixture(t)
	r.Original.Proof.Proof.ID, r.Original.Proof.Proof.Subject = auth.ProofID(id), user
	r.Original.CredentialID, r.FactorAuthorityVersion = id, 7
	frame, err := r.Original.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(frame)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	defer clear(key)
	r.Original.Signature = ed25519.Sign(key, frame)
	wire, err := encodeFactorVerificationRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
 VALUES($1,'tenant-a',$2,$1,2,7,$3,'identity.mfa.totp-verify',$4)`, id, user, command, wire); err != nil {
		t.Fatal("insert native original signed evidence", err)
	}
	return id
}

func insertUserAnonymizeTOTPVerificationJournal(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, purpose string) []byte {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(id))
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, purpose); err != nil {
		t.Fatal("insert original native command claim", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, purpose); err != nil {
		t.Fatal("insert original native command journal", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET state='committed',generation=1,attempt=1,lease_owner=decode(repeat('01',16),'hex'),lease_until=now(),heartbeat_at=now(),created_at=now(),updated_at=now(),result_version=1,terminal_class='committed',result=decode('01','hex'),terminal_at=now() WHERE command_id=$1`, raw); err != nil {
		t.Fatal("commit original native fixture command", err)
	}
	return raw
}

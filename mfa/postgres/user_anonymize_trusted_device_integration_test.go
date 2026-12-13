//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Native schema/transaction witnesses use synthetic issuance custody. They do
// not prove sign-in or administrator authentication; Reference owns that proof.
func TestUserAnonymizeTrustedDeviceStorageAndOptionalRevokeHistory(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		name := "issuance-only"
		if revoke {
			name = "installed-revocation"
		}
		t.Run(name, func(t *testing.T) {
			f, user, factor := newUserAnonymizeTrustedDeviceFixture(t, revoke, false)
			active := insertUserAnonymizeTrustedDevice(t, f, "tenant-a", user, factor, "active", "3")
			legacy := insertUserAnonymizeTrustedDevice(t, f, "tenant-a", user, factor, "revoked", "8")
			other, signup := f.prepare(t, "identity.password.signup")
			otherFactor := seedUserAnonymizeTrustedDeviceFactor(t, f, "tenant-a", other, signup)
			insertUserAnonymizeTrustedDevice(t, f, "tenant-a", other, otherFactor, "active", "6")
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-b',$1,'active',1)`, user); err != nil {
				t.Fatal(err)
			}
			foreignSignup := insertUserAnonymizeTrustedDeviceCommand(t, f, "tenant-b", "identity.password.signup")
			foreignFactor := seedUserAnonymizeTrustedDeviceFactor(t, f, "tenant-b", user, foreignSignup)
			insertUserAnonymizeTrustedDevice(t, f, "tenant-b", user, foreignFactor, "active", "9")
			var originalEffect trustedDeviceRevokeEffect
			var originalBinding identity.CommandBinding
			var explicit mfa.TrustedDeviceID
			if revoke {
				explicit = insertUserAnonymizeTrustedDevice(t, f, "tenant-a", user, factor, "active", "12")
				command := insertUserAnonymizeTrustedDeviceCommand(t, f, "tenant-a", "identity.mfa.trusted-device-revoke")
				originalBinding = identity.CommandBinding{
					TenantID: "tenant-a", UserID: identity.UserID(user), CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(command)),
					ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, RecordID: user,
					OperationID: "identity.mfa.trusted-device-revoke", SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1,
					PolicyID: "synthetic-revoke", PolicyVersion: 1, CorrelationID: "synthetic-revoke",
				}
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				originalEffect, err = stageTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(tx), originalBinding, explicit, time.Now().UTC().Truncate(time.Microsecond))
				if err != nil {
					_ = tx.Rollback(f.ctx)
					t.Fatal("seed actual original revocation storage effect", err)
				}
				if err := tx.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			scope, _, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
				t.Fatal(err)
			}
			before := userAnonymizeTrustedDeviceRetainedSnapshot(t, f)
			var foreignBefore, foreignAfter string
			const foreignSnapshot = `SELECT jsonb_agg(to_jsonb(d)-ARRAY['payload_erased_cascade_id','payload_erased_generation'] ORDER BY tenant_id,user_id,device_id)::text
 FROM identity_mfa.trusted_devices d WHERE tenant_id<>'tenant-a' OR user_id<>$1`
			if err := f.pool.Raw().QueryRow(f.ctx, foreignSnapshot, user).Scan(&foreignBefore); err != nil {
				t.Fatal(err)
			}
			protected := userAnonymizeTrustedDeviceProtectedSnapshot(t, f)
			installUserAnonymizeTrustedDeviceErasure(t, f, revoke)
			if got := userAnonymizeTrustedDeviceRetainedSnapshot(t, f); !reflect.DeepEqual(got, before) {
				t.Fatal("schema expansion changed retained issuance/revocation history")
			}
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			page, err := eraseUserAnonymizeTrustedDevices(f.ctx, tx, scope, UserAnonymizeTrustedDevicePage{Limit: 1})
			if err != nil || page.Erased != 1 || !page.More || page.NextAfter == "" {
				t.Fatal("bounded borrowed page failed", page, err)
			}
			if got := userAnonymizeTrustedDeviceRetainedSnapshot(t, f); !reflect.DeepEqual(got, before) {
				t.Fatal("provisional cleanup escaped borrowed transaction")
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			cursor := mfa.TrustedDeviceID("")
			erased := 0
			for i := 0; i < 4; i++ {
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				page, err := eraseUserAnonymizeTrustedDevices(f.ctx, tx, scope, UserAnonymizeTrustedDevicePage{After: cursor, Limit: 1})
				if err != nil {
					_ = tx.Rollback(f.ctx)
					t.Fatal(err)
				}
				if err := tx.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
				erased += int(page.Erased)
				if page.Erased != 0 && page.NextAfter <= cursor {
					t.Fatal("committed cursor did not advance")
				}
				cursor = page.NextAfter
				if !page.More {
					break
				}
			}
			want := 2
			if revoke {
				want = 3
			}
			if erased != want {
				t.Fatal("traversal skipped retained active or revoked payload", erased)
			}
			if got := userAnonymizeTrustedDeviceRetainedSnapshot(t, f); !reflect.DeepEqual(got, before) {
				t.Fatal("cleanup changed immutable raw issuance/revoke lineage or another scope")
			}
			if got := userAnonymizeTrustedDeviceProtectedSnapshot(t, f); got != protected {
				t.Fatal("cleanup changed command receipts, factor authority or optional revocation generation")
			}
			if err := f.pool.Raw().QueryRow(f.ctx, foreignSnapshot, user).Scan(&foreignAfter); err != nil || foreignAfter != foreignBefore {
				t.Fatal("cleanup changed foreign credentials or metadata", err)
			}
			var count int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.trusted_devices
 WHERE tenant_id='tenant-a' AND user_id=$1 AND state='revoked' AND payload_erased_generation=1
 AND digest IS NULL AND continuation_scope_digest IS NULL AND session_digest IS NULL AND session_authority IS NULL
 AND ((device_id=$2 AND version=4) OR (device_id=$3 AND version=8) OR (device_id=$4 AND version=13))`, user, string(active), string(legacy), string(explicit)).Scan(&count); err != nil || count != want {
				t.Fatal("disposal lost exact generic terminal transition or previous terminal version", count, err)
			}
			tx, err = f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			retry, err := eraseUserAnonymizeTrustedDevices(f.ctx, tx, scope, UserAnonymizeTrustedDevicePage{Limit: 64})
			if err != nil || retry != (UserAnonymizeTrustedDevicePageResult{}) {
				t.Fatal("retry resurrected original payload or cursor", retry, err)
			}
			if revoke {
				recovered, err := recoverTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(tx).query, originalBinding, explicit)
				if err != nil || !reflect.DeepEqual(recovered, originalEffect) {
					t.Fatal("erasure hid exact original revocation receipt", err)
				}
				rows, err := lockTrustedDeviceRevokeRows(f.ctx, trustedDeviceRevokeStoreForTest(tx).query, originalBinding, "", time.Now().UTC())
				if err != nil || len(rows) != 0 {
					t.Fatal("ordinary state-only revoke consumer treated disposed payload as live", err)
				}
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			for _, mutation := range []string{
				`UPDATE identity_mfa.trusted_devices SET digest=decode(repeat('01',32),'hex') WHERE device_id=$1`,
				`UPDATE identity_mfa.trusted_devices SET state='active',version=version+1 WHERE device_id=$1`,
				`UPDATE identity_mfa.trusted_devices SET deployment='substituted' WHERE device_id=$1`,
				`UPDATE identity_mfa.trusted_devices SET payload_erased_generation=NULL WHERE device_id=$1`,
				`DELETE FROM identity_mfa.trusted_devices WHERE device_id=$1`,
			} {
				if _, err := f.pool.Raw().Exec(f.ctx, mutation, string(active)); err == nil {
					t.Fatal("disposed history was mutable")
				}
			}
		})
	}
}

func TestUserAnonymizeTrustedDeviceNativeUseDeniesDisposedPayload(t *testing.T) {
	f, user, factor := newUserAnonymizeTrustedDeviceFixture(t, true, true)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=1 WHERE tenant_id='tenant-a' AND user_id=$1;
 UPDATE identity_mfa.totp_factors SET state=2,encrypted_secret=decode('01','hex'),confirmed_at=created_at WHERE tenant_id='tenant-a' AND user_id=$1`, pgx.QueryExecModeSimpleProtocol, user); err != nil {
		t.Fatal(err)
	}
	id := insertUserAnonymizeTrustedDevice(t, f, "tenant-a", user, factor, "active", "1")
	origin, _ := base64.RawURLEncoding.Strict().DecodeString(string(id))
	digest := sha256.Sum256(origin)
	readSQL := strings.ReplaceAll(trustedDeviceCompletionReadSQL, "@lookups@", "(1::bigint,$5::bytea)")
	countRows := func(tx pgx.Tx, statement string, args ...any) int {
		t.Helper()
		rows, err := tx.Query(f.ctx, statement, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			count++
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return count
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	readArgs := []any{"synthetic-deployment", "tenant-a", user, "synthetic_session", digest[:]}
	lockArgs := []any{"tenant-a", user, string(id), "synthetic-deployment", int64(1), digest[:], "synthetic_session"}
	if countRows(tx, readSQL, readArgs...) != 1 || countRows(tx, trustedDeviceCompletionLockSQL, lockArgs...) != 1 {
		t.Fatal("native supported read/lock did not establish usable pre-disposal custody")
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	scope, _, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	tx, err = f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	page, err := eraseUserAnonymizeTrustedDevices(f.ctx, tx, scope, UserAnonymizeTrustedDevicePage{Limit: 1})
	if err != nil || page.Erased != 1 {
		t.Fatal(err)
	}
	if countRows(tx, readSQL, readArgs...) != 0 || countRows(tx, trustedDeviceCompletionLockSQL, lockArgs...) != 0 {
		t.Fatal("supported native reader/lock accepted disposed former-active custody")
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestUserAnonymizeTrustedDeviceRefusesUnknownCustodyAndExhaustedActiveVersion(t *testing.T) {
	for _, kind := range []string{"unknown-original", "exhausted-active", "absent-ready-index"} {
		t.Run(kind, func(t *testing.T) {
			f, user, factor := newUserAnonymizeTrustedDeviceFixture(t, false, kind != "absent-ready-index")
			version := "1"
			if kind == "exhausted-active" {
				version = "18446744073709551615"
			}
			id := insertUserAnonymizeTrustedDevice(t, f, "tenant-a", user, factor, "active", version)
			if kind == "unknown-original" {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET state='pending',terminal_class=NULL,result=NULL,result_version=NULL,terminal_at=NULL
 WHERE command_id=(SELECT issuing_command_id FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND device_id=$1)`, string(id)); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user), CascadeID: "AQAAAAAAAAAAAAAAAAAAAA", Generation: 1}
			page, err := eraseUserAnonymizeTrustedDevices(f.ctx, tx, scope, UserAnonymizeTrustedDevicePage{Limit: 1})
			if err == nil || page != (UserAnonymizeTrustedDevicePageResult{}) {
				t.Fatal("unknown custody, exhausted generation or missing schema silently became progress", page, err)
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			var retained int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND device_id=$1
 AND digest IS NOT NULL AND continuation_scope_digest IS NOT NULL AND session_digest IS NOT NULL AND session_authority IS NOT NULL AND state='active'`, string(id)).Scan(&retained); err != nil || retained != 1 {
				t.Fatal("failed page lost retained original material", err)
			}
		})
	}
}

func TestUserAnonymizeTrustedDevicePublicAdmission(t *testing.T) {
	f, user, factor := newUserAnonymizeTrustedDeviceFixture(t, false, true)
	insertUserAnonymizeTrustedDevice(t, f, "tenant-a", user, factor, "active", "1")
	insertUserAnonymizeTrustedDevice(t, f, "tenant-a", user, factor, "revoked", "2")
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	held, err := EraseUserAnonymizeTrustedDevicePage(f.ctx, tx, scope, selection, UserAnonymizeTrustedDevicePage{Limit: 1})
	if err != nil || held != (UserAnonymizeTrustedDevicePageResult{Held: true}) {
		t.Fatal("current hold did not deterministically preserve cursor/material", held, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	tx, err = f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	bad := selection
	bad.Contract.Version++
	if result, err := EraseUserAnonymizeTrustedDevicePage(f.ctx, tx, scope, bad, UserAnonymizeTrustedDevicePage{Limit: 1}); err == nil || result != (UserAnonymizeTrustedDevicePageResult{}) {
		t.Fatal("substituted frozen consumer obtained disposal authority")
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	page, err := EraseUserAnonymizeTrustedDevicePage(f.ctx, tx, scope, selection, UserAnonymizeTrustedDevicePage{Limit: 1})
	if err != nil || page.Erased != 1 || page.Held || !page.More {
		t.Fatal("exact current unheld pending admission did not dispose native payload", page, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=11,privacy_epoch=privacy_epoch+1 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	tx, err = f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	held, err = EraseUserAnonymizeTrustedDevicePage(f.ctx, tx, scope, selection, UserAnonymizeTrustedDevicePage{After: page.NextAfter, Limit: 1})
	if err != nil || held != (UserAnonymizeTrustedDevicePageResult{Held: true}) {
		t.Fatal("later legal-hold placement did not freeze the committed cursor", held, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=12 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	tx, err = f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	last, err := EraseUserAnonymizeTrustedDevicePage(f.ctx, tx, scope, selection, UserAnonymizeTrustedDevicePage{After: page.NextAfter, Limit: 1})
	if err != nil || last.Erased != 1 || last.Held || last.More || last.NextAfter <= page.NextAfter {
		t.Fatal("lawful later hold release did not resume the same original admission and cursor", last, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestUserAnonymizeTrustedDeviceDatabaseAdmissionGuard(t *testing.T) {
	f, user, factor := newUserAnonymizeTrustedDeviceFixture(t, true, true)
	id := insertUserAnonymizeTrustedDevice(t, f, "tenant-a", user, factor, "active", "1")
	other, signup := f.prepare(t, "identity.password.signup")
	otherFactor := seedUserAnonymizeTrustedDeviceFactor(t, f, "tenant-a", other, signup)
	otherID := insertUserAnonymizeTrustedDevice(t, f, "tenant-a", other, otherFactor, "active", "1")
	scope, _, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	for _, variant := range []struct {
		name, user, device, generation, setup string
	}{
		{"no-subject-admission", other, string(otherID), "1", ""},
		{"wrong-generation", user, string(id), "2", ""},
		{"current-hold", user, string(id), "1", ""},
		{"hold-cleared-without-generation", user, string(id), "1", `UPDATE identity.users SET legal_hold=false WHERE tenant_id='tenant-a' AND user_id=$1`},
		{"impossible-hold-parity", user, string(id), "1", `UPDATE identity.users SET legal_hold=false,legal_hold_version=11 WHERE tenant_id='tenant-a' AND user_id=$1`},
		{"stale-user-version", user, string(id), "1", `UPDATE identity.users SET legal_hold=false,legal_hold_version=10,version=version+1 WHERE tenant_id='tenant-a' AND user_id=$1`},
		{"stale-authority", user, string(id), "1", `UPDATE identity.users SET legal_hold=false,legal_hold_version=10,authority_version=authority_version+1 WHERE tenant_id='tenant-a' AND user_id=$1`},
		{"stale-privacy-epoch", user, string(id), "1", `UPDATE identity.users SET legal_hold=false,legal_hold_version=10,privacy_epoch=privacy_epoch+1 WHERE tenant_id='tenant-a' AND user_id=$1`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if variant.setup != "" {
				if _, err := tx.Exec(f.ctx, variant.setup, variant.user); err != nil {
					t.Fatal(err)
				}
			}
			_, err = tx.Exec(f.ctx, userAnonymizeTrustedDeviceEraseSQL, "tenant-a", variant.user, variant.device, string(scope.CascadeID), variant.generation)
			pg, ok := err.(*pgconn.PgError)
			if !ok || pg.Code != "23514" || pg.ConstraintName != "mfa_trusted_device_erasure_guard" {
				t.Fatal("direct storage disposal bypassed current exact native admission", err)
			}
		})
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if tag, err := tx.Exec(f.ctx, userAnonymizeTrustedDeviceEraseSQL, "tenant-a", user, string(id), string(scope.CascadeID), "1"); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("current hold release did not admit the unchanged original cascade", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=12,privacy_epoch=privacy_epoch+1 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	tx, err = f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if tag, err := tx.Exec(f.ctx, userAnonymizeTrustedDeviceEraseSQL, "tenant-a", user, string(id), string(scope.CascadeID), "1"); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("lawful later hold placement/release did not retain the same admitted cascade", err)
	}
}

func newUserAnonymizeTrustedDeviceFixture(t *testing.T, revoke, erase bool) (*ssoOIDCJITFactorMigrationFixture, string, string) {
	t.Helper()
	f := newSSOOIDCJITFactorMigrationFixture(t, TOTPFactorMigrationSource{Base: MigrationSource{Version: 1}, Version: 2})
	history, err := userAnonymizeTrustedDeviceBaseHistory(t, revoke).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		f.apply(t, step)
	}
	user, signup := f.prepare(t, "identity.password.signup")
	factor := seedUserAnonymizeTrustedDeviceFactor(t, f, "tenant-a", user, signup)
	if erase {
		installUserAnonymizeTrustedDeviceErasure(t, f, revoke)
	}
	return f, user, factor
}

func installUserAnonymizeTrustedDeviceErasure(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, revoke bool) {
	t.Helper()
	history, err := (UserAnonymizeTrustedDeviceMigrationSource{Base: userAnonymizeTrustedDeviceBaseHistory(t, revoke), Version: 20, ValidationVersion: 21, IndexVersion: 22, WithRevocationHistory: revoke}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[len(history)-3:] {
		// Transactional SET LOCAL and metadata lock bounds need a real transaction.
		if step.TransactionMode() == migrations.TransactionModeDefault {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(f.ctx, step.UpSQL()); err != nil {
				_ = tx.Rollback(f.ctx)
				if pg, ok := err.(*pgconn.PgError); ok {
					t.Fatalf("native migration %s: %s position=%d internal-position=%d detail=%s context=%s", step.Name(), pg.Message, pg.Position, pg.InternalPosition, pg.Detail, pg.Where)
				}
				t.Fatal(err)
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
		} else {
			f.apply(t, step)
		}
	}
}

func seedUserAnonymizeTrustedDeviceFactor(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, tenant, user string, signup []byte) string {
	t.Helper()
	command := insertUserAnonymizeTrustedDeviceCommand(t, f, tenant, "identity.mfa.enable")
	id := base64.RawURLEncoding.EncodeToString(command)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities
 (tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,$2,7,0,$3,'identity.password.signup');`, tenant, user, signup); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,created_command_id,created_purpose,created_at,enrollment_expires_at)
 VALUES($1,$2,$3,3,1,1,'SHA1',6,30,1,'synthetic issuer',$4,'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z')`, tenant, user, id, command); err != nil {
		t.Fatal(err)
	}
	return id
}

func insertUserAnonymizeTrustedDeviceCommand(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, tenant, purpose string) []byte {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, tenant, purpose); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($1,$2,$3,'committed',1,1,decode(repeat('01',16),'hex'),now(),now(),now(),now(),1,'committed',decode('01','hex'),now())`, raw, tenant, purpose); err != nil {
		t.Fatal(err)
	}
	return raw
}

func insertUserAnonymizeTrustedDevice(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, tenant, user, factor, state, version string) mfa.TrustedDeviceID {
	t.Helper()
	command := insertUserAnonymizeTrustedDeviceCommand(t, f, tenant, "identity.mfa.totp-verify")
	id := base64.RawURLEncoding.EncodeToString(command)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.trusted_devices
 (tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,primary_command_id,continuation_id,continuation_scope_digest,continuation_version,session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority)
 VALUES($1,$2,$3,'synthetic-deployment',$4,$5::numeric,1,sha256($6::bytea),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '24 hours',$7,1,7,$6,'identity.mfa.totp-verify',$3,$3,sha256($6::bytea),1,'synthetic_session',$3,1,$3,1,1,sha256($6::bytea),'{"synthetic":"bounded"}')`, tenant, user, id, state, version, command, factor); err != nil {
		t.Fatal(err)
	}
	return mfa.TrustedDeviceID(id)
}

func userAnonymizeTrustedDeviceRetainedSnapshot(t *testing.T, f *ssoOIDCJITFactorMigrationFixture) []string {
	t.Helper()
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT (to_jsonb(d)-ARRAY['digest','continuation_scope_digest','session_digest','session_authority','state','version','payload_erased_cascade_id','payload_erased_generation'])::text FROM identity_mfa.trusted_devices d ORDER BY tenant_id,user_id,device_id`)
	if err != nil {
		t.Fatal(err)
	}
	values, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return values
}

func userAnonymizeTrustedDeviceProtectedSnapshot(t *testing.T, f *ssoOIDCJITFactorMigrationFixture) string {
	t.Helper()
	var value string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,user_id) FROM identity_mfa.factor_authorities c),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,factor_id) FROM identity_mfa.totp_factors c))::text`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	var optional bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('identity_mfa.trusted_device_revocation_authorities') IS NOT NULL`).Scan(&optional); err != nil {
		t.Fatal(err)
	}
	if optional {
		var authority string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY tenant_id,user_id),'[]'::jsonb)::text FROM identity_mfa.trusted_device_revocation_authorities a`).Scan(&authority); err != nil {
			t.Fatal(err)
		}
		value += authority
	}
	return value
}

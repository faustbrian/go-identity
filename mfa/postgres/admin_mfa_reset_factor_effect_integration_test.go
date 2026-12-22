//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/jackc/pgx/v5"
)

// Storage-only native SQL oracle. The existing fixture verifies the exact owned
// loopback cluster and creates a disposable database. Private row facts and raw
// transactions below are not authenticated approval, public reset admission or
// native coordinator Work. All added schema/data and effects finally roll back.
func TestAdminMFAResetFactorEffectNativeRowsPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	f.insertDevice(t, "active", "reset-storage-deployment")
	opCreate := f.command(t, "tenant-a", "identity.mfa.enable")
	opActivate := f.command(t, "tenant-a", "identity.mfa.otp-verify")
	setCreate := f.command(t, "tenant-a", "identity.mfa.enable")
	resetRaw := f.command(t, "tenant-a", "identity.admin.mfa-reset")
	// Command rows for the pending enrollments, created before the fixture
	// transaction locks identity.commands for its foreign keys.
	keyCreates := make([][]byte, 70)
	for i := range keyCreates {
		keyCreates[i] = f.command(t, "tenant-a", "identity.mfa.security-key-register-options")
	}
	newID := func() string {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return string(id)
	}
	otpFactor, recoverySet := newID(), newID()
	setup, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = setup.Rollback(context.Background()) })
	// Reuse exact native schema owners, not relaxed test tables. These optional
	// suffixes are deliberately scoped to this rollback-only fixture transaction.
	for _, migration := range []struct{ name, sql string }{
		{"recovery sets", recoverySetSQL},
		{"factor references", factorReferenceSQL},
		{"TOTP proof records", factorVerificationSQL},
		{"TOTP management", factorManagementSQL},
		{"OTP factors", otpFactorSQL},
		{"OTP proof records", otpFactorVerificationSQL},
		{"OTP management", otpFactorManagementSQL},
		{"security-key enrollments", securityKeyEnrollmentSQL},
		// The fixture transaction builds the subject index non-concurrently.
		{"security-key subject index", strings.Replace(securityKeyEnrollmentSubjectIndexSQL, " CONCURRENTLY", "", 1)},
		{"security-key factors", securityKeyFactorSQL},
	} {
		if _, err := setup.Exec(f.ctx, migration.sql); err != nil {
			t.Fatal("apply actual native schema suffix: "+migration.name, err)
		}
	}
	if _, err := setup.Exec(f.ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
VALUES('tenant-a','storage-owner','reset-otp-email','email','reset-storage@example.invalid',true,true,1,2,1,clock_timestamp())`); err != nil {
		t.Fatal("seed actual identifier reference", err)
	}
	if _, err := setup.Exec(f.ctx, `INSERT INTO identity_mfa.otp_factors(
tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,
created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
VALUES('tenant-a','storage-owner',$1,2,1,1,'email','reset-otp-email',1,1,$2,'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes',clock_timestamp(),$3,1,1)`, otpFactor, opCreate, opActivate); err != nil {
		t.Fatal("seed constrained confirmed native OTP row", err)
	}
	if _, err := setup.Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=2 WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND version=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := setup.Exec(f.ctx, `INSERT INTO identity_mfa.recovery_sets(tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
VALUES('tenant-a','storage-owner',$1,$2,1,1,2,1,1,$3,'identity.mfa.enable',clock_timestamp())`, recoverySet, f.factor, setCreate); err != nil {
		t.Fatal("seed actual native recovery set", err)
	}
	codeDigest := sha256.Sum256([]byte("synthetic digest-only native storage fixture"))
	if _, err := setup.Exec(f.ctx, `INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest) VALUES('tenant-a',$1,0,$2)`, recoverySet, codeDigest[:]); err != nil {
		t.Fatal(err)
	}

	store := func(tx pgx.Tx) adminMFAResetFactorEffectStore {
		return adminMFAResetFactorEffectStore{
			query: func(ctx context.Context, sql string, args ...any) (adminMFAResetEffectRows, error) {
				return tx.Query(ctx, sql, args...)
			},
			exec: func(ctx context.Context, sql string, args ...any) (int64, error) {
				tag, err := tx.Exec(ctx, sql, args...)
				return tag.RowsAffected(), err
			},
		}
	}
	snapshot := func(tx pgx.Tx) string {
		t.Helper()
		var value string
		if err := tx.QueryRow(f.ctx, `SELECT jsonb_build_object(
'authority',(SELECT to_jsonb(a) FROM identity_mfa.factor_authorities a WHERE tenant_id='tenant-a' AND user_id='storage-owner'),
'totp',(SELECT jsonb_agg(to_jsonb(t) ORDER BY factor_id) FROM identity_mfa.totp_factors t WHERE tenant_id='tenant-a' AND user_id='storage-owner'),
'otp',(SELECT jsonb_agg(to_jsonb(o) ORDER BY factor_id) FROM identity_mfa.otp_factors o WHERE tenant_id='tenant-a' AND user_id='storage-owner'),
'recovery',(SELECT jsonb_agg(to_jsonb(r) ORDER BY set_id) FROM identity_mfa.recovery_sets r WHERE tenant_id='tenant-a' AND user_id='storage-owner'),
'codes',(SELECT jsonb_agg(to_jsonb(c) ORDER BY set_id,code_index) FROM identity_mfa.recovery_codes c WHERE tenant_id='tenant-a'),
'devices',(SELECT jsonb_agg(to_jsonb(d) ORDER BY device_id) FROM identity_mfa.trusted_devices d WHERE tenant_id='tenant-a' AND user_id='storage-owner'),
'references',(SELECT jsonb_agg(to_jsonb(r) ORDER BY factor_id) FROM identity_mfa.factor_references r WHERE tenant_id='tenant-a' AND user_id='storage-owner'),
'command_count',(SELECT count(*) FROM identity.commands))::text`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	baseline := snapshot(setup)
	for _, selected := range []struct {
		name   string
		target mfa.FactorTarget
		factor string
	}{
		{"one TOTP", mfa.OneFactor, f.factor},
		{"one OTP", mfa.OneFactor, otpFactor},
		{"native all", mfa.AllFactors, ""},
	} {
		t.Run(selected.name, func(t *testing.T) {
			// A real pgx nested transaction is a PostgreSQL savepoint in the
			// same fixture transaction: lock and stage borrow it together.
			tx, err := setup.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: "tenant-a", UserID: "storage-owner", AdministratorID: "reset-administrator", ApproverID: "reset-approver", Target: selected.target, FactorID: mfa.FactorID(selected.factor), ExpectedAuthorityVersion: 1, Reason: "synthetic private storage reset"})
			if err != nil {
				t.Fatal(err)
			}
			binding := identity.CommandBinding{CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(resetRaw)), TenantID: "tenant-a", UserID: "storage-owner", ActorID: "reset-administrator", ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-reset"}
			var siblingBefore string
			siblingSQL := `SELECT to_jsonb(o)::text FROM identity_mfa.otp_factors o WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND factor_id=$1`
			siblingID := otpFactor
			if selected.factor == otpFactor {
				siblingSQL = `SELECT to_jsonb(t)::text FROM identity_mfa.totp_factors t WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND factor_id=$1`
				siblingID = f.factor
			}
			if selected.target == mfa.OneFactor {
				if err := tx.QueryRow(f.ctx, siblingSQL, siblingID).Scan(&siblingBefore); err != nil {
					t.Fatal(err)
				}
			}
			effect, err := lockAdminMFAResetFactorEffect(f.ctx, store(tx), binding, intent, FactorProfiles{})
			if err != nil {
				t.Fatal("lock exact constrained native rows", err)
			}
			if err := stageAdminMFAResetFactorEffect(f.ctx, store(tx), effect); err != nil {
				t.Fatal("stage erasure using actual native SQL", err)
			}
			var version string
			var active int32
			if err := tx.QueryRow(f.ctx, `SELECT version::text,active_factors FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='storage-owner'`).Scan(&version, &active); err != nil {
				t.Fatal(err)
			}
			wantActive := int32(1)
			if selected.target == mfa.AllFactors {
				wantActive = 0
			}
			if version != "2" || active != wantActive {
				t.Fatal("native effect did not advance authority exactly once/preserve sibling active count")
			}
			if selected.target == mfa.OneFactor {
				var siblingAfter string
				if err := tx.QueryRow(f.ctx, siblingSQL, siblingID).Scan(&siblingAfter); err != nil || siblingAfter != siblingBefore {
					t.Fatal("one-scope reset changed unrelated native factor", err)
				}
			}
			for _, row := range effect.factors {
				var erased bool
				query := `SELECT state=3 AND row_version=2 AND encrypted_secret IS NULL AND last_step IS NULL FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND factor_id=$1`
				if row.method == "otp" {
					query = `SELECT state=3 AND row_version=2 AND identifier_id IS NULL AND identifier_version IS NULL AND verification_version IS NULL FROM identity_mfa.otp_factors WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND factor_id=$1`
				}
				if err := tx.QueryRow(f.ctx, query, row.id).Scan(&erased); err != nil || !erased {
					t.Fatal("selected native custody was not erased under its real constraints", err)
				}
			}
			var retired, devicesRevoked, digestRetained bool
			if err := tx.QueryRow(f.ctx, `SELECT
(SELECT state=3 AND row_version=2 FROM identity_mfa.recovery_sets WHERE tenant_id='tenant-a' AND set_id=$1),
NOT EXISTS(SELECT 1 FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND (state<>'revoked' OR version<>2 OR revoked_command_id IS NOT NULL)),
(SELECT digest=$2 FROM identity_mfa.recovery_codes WHERE tenant_id='tenant-a' AND set_id=$1 AND code_index=0)`, recoverySet, codeDigest[:]).Scan(&retired, &devicesRevoked, &digestRetained); err != nil || !retired || !devicesRevoked || !digestRetained {
				t.Fatal("native recovery/device invalidation changed historical attribution or omitted rows", err)
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			if snapshot(setup) != baseline {
				t.Fatal("same-transaction rollback left factor/recovery/device/authority effects")
			}
		})
	}

	t.Run("native all rejects external reference without mutation", func(t *testing.T) {
		tx, err := setup.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		if _, err := tx.Exec(f.ctx, `INSERT INTO identity_mfa.factor_references(tenant_id,user_id,factor_id,method) VALUES('tenant-a','storage-owner',$1,'security-key')`, newID()); err != nil {
			t.Fatal("seed valid external method identity only", err)
		}
		before := snapshot(tx)
		intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: "tenant-a", UserID: "storage-owner", AdministratorID: "reset-administrator", ApproverID: "reset-approver", Target: mfa.AllFactors, ExpectedAuthorityVersion: 1, Reason: "synthetic private storage reset"})
		if err != nil {
			t.Fatal(err)
		}
		binding := identity.CommandBinding{CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(resetRaw)), TenantID: "tenant-a", UserID: "storage-owner", ActorID: "reset-administrator", ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-reset"}
		if _, err := lockAdminMFAResetFactorEffect(f.ctx, store(tx), binding, intent, FactorProfiles{}); !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatalf("native-all accepted unsupported external factor reference: %v", err)
		}
		if snapshot(tx) != before {
			t.Fatal("unsupported external scope changed native state")
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	})
	// With security keys selected the guard follows live security-key state:
	// an abandoned (expired) pending enrollment is erased by native-all while
	// TOTP and OTP stay the erased active factors, and a disabled enrollment's
	// surviving immutable reference no longer blocks recovery.
	for _, c := range []struct {
		name    string
		pending int
		expires string
	}{
		{"selected native all erases abandoned pending security key", 1, "clock_timestamp()-interval '15 minutes'"},
		{"selected native all erases live pending security key", 1, "clock_timestamp()+interval '5 minutes'"},
		{"selected native all erases more than 65 pending security keys", 70, "clock_timestamp()+interval '5 minutes'"},
		{"selected native all ignores stale security-key reference", 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			tx, err := setup.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			factor := newID()
			for i := 0; i < c.pending; i++ {
				id := factor
				if i > 0 {
					id = newID()
				}
				if _, err := tx.Exec(f.ctx, `INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at)
VALUES('tenant-a','storage-owner',$1,1,1,'example.com','https://login.example.com',1,decode(repeat('04',32),'hex'),$2,'identity.mfa.security-key-register-options',`+c.expires+`-interval '5 minutes',`+c.expires+`)`, id, keyCreates[i]); err != nil {
					t.Fatal("seed pending security key", err)
				}
			}
			if c.pending == 0 {
				if _, err := tx.Exec(f.ctx, `INSERT INTO identity_mfa.factor_references(tenant_id,user_id,factor_id,method) VALUES('tenant-a','storage-owner',$1,'security-key')`, factor); err != nil {
					t.Fatal("seed stale security-key reference", err)
				}
			}
			intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: "tenant-a", UserID: "storage-owner", AdministratorID: "reset-administrator", ApproverID: "reset-approver", Target: mfa.AllFactors, ExpectedAuthorityVersion: 1, Reason: "synthetic private storage reset"})
			if err != nil {
				t.Fatal(err)
			}
			binding := identity.CommandBinding{CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(resetRaw)), TenantID: "tenant-a", UserID: "storage-owner", ActorID: "reset-administrator", ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-reset"}
			if _, err := lockAdminMFAResetFactorEffect(f.ctx, store(tx), binding, intent, FactorProfiles{}); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatalf("unselected native-all accepted a security-key reference: %v", err)
			}
			effect, err := lockAdminMFAResetFactorEffect(f.ctx, store(tx), binding, intent, FactorProfiles{OTP: true, SecurityKeys: true})
			if err != nil {
				t.Fatal("selected native-all denied without live security-key state", err)
			}
			if err := stageAdminMFAResetFactorEffect(f.ctx, store(tx), effect); err != nil {
				t.Fatal(err)
			}
			var version string
			var active int32
			var pending, references int
			if err := tx.QueryRow(f.ctx, `SELECT a.version::text,a.active_factors,(SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id='tenant-a' AND user_id='storage-owner'),(SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND method='security-key') FROM identity_mfa.factor_authorities a WHERE a.tenant_id='tenant-a' AND a.user_id='storage-owner'`).Scan(&version, &active, &pending, &references); err != nil {
				t.Fatal(err)
			}
			if version != "2" || active != 0 || pending != 0 || references != max(c.pending, 1) {
				t.Fatal("selected native-all did not reset to known-empty with the reference intact", version, active, pending, references)
			}
		})
	}
	if snapshot(setup) != baseline {
		t.Fatal("storage-only cases left persistent native effects")
	}
	// No helper above returns factor secrets, codes, sessions or a commit receipt.
	// Rolling back setup removes optional suffixes before existing fixture cleanup.
	if err := setup.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
}

//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// Reuse the existing native owner, coordinator and owned-cluster fixture. This
// tests the selected MFA reader in genuine Work, not password/OTP authentication
// or public selected-reset invocation. No reduced reset plan is manufactured.
func emailOTPResetReaderWork(t *testing.T, ctx context.Context, pool *database.Pool) (*kernel.Coordinator, kernel.Work, *oauthSessionFactorInvocation) {
	t.Helper()
	repository, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	op := session.RevokeOneOperation()
	owner := &oauthSessionFactorInvocation{op: op, record: oauthSessionFactorRecord(t), pool: pool}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, &signupFactorAudit{}, &signupFactorOutbox{}, owner})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, RecordID: "reader-fixture-session", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "policy", PolicyVersion: 1, CorrelationID: string(id)}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{{Name: "factor-test", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "selected-reader"}}}})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "user-a"}, Subject: audit.SubjectInput{Type: "session", ID: binding.RecordID}, Context: audit.ContextInput{TenantID: "tenant-a", CorrelationID: string(id)}, Policy: audit.PolicyMetadata{PolicyID: "policy", Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "session", "aggregate.id": binding.RecordID, "aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, "session", seed)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "session", Feature: &kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, Lifecycle: &kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: 1, AfterVersion: 2}, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = coordinator.Abort(w, identity.UnavailableError{}) })
	return coordinator, w, owner
}

func TestEmailOTPResetAuthorityReaderNativePostgres(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPFactorUnmanagedHistory())
	if _, err := f.pool.Raw().Exec(f.ctx, emailOTPResetReaderSeedSQL); err != nil {
		t.Fatal("seed actual native factor owners", err)
	}
	for _, profile := range []struct {
		name    string
		version uint64
	}{{"request-current", 0}, {"completion-original", 1}} {
		for _, mode := range []string{"known-empty", "missing", "active", "advanced", "pending-totp", "pending-otp", "expired-pending-totp", "expired-pending-otp"} {
			t.Run(profile.name+"/"+mode, func(t *testing.T) {
				coordinator, w, owner := emailOTPResetReaderWork(t, f.ctx, f.pool)
				binding, err := w.Scope()
				if err != nil {
					t.Fatal(err)
				}
				user := identity.UserID("user-a")
				switch mode {
				case "missing":
					user = "no-factor-root"
				case "active", "advanced":
					active := int32(0)
					if mode == "active" {
						active = 1
					}
					if _, err := w.Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET version=2,active_factors=$1 WHERE tenant_id='tenant-a' AND user_id='user-a'`, active); err != nil {
						t.Fatal(err)
					}
				case "pending-totp", "expired-pending-totp":
					if _, err := w.Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET state=1,encrypted_secret=decode('01','hex') WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
						t.Fatal(err)
					}
					if mode == "pending-totp" {
						if _, err := w.Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET created_at=clock_timestamp(),enrollment_expires_at=clock_timestamp()+interval '5 minutes' WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
							t.Fatal(err)
						}
					}
				case "pending-otp", "expired-pending-otp":
					if _, err := w.Exec(f.ctx, `UPDATE identity_mfa.otp_factors SET state=1,identifier_id='reader-email',identifier_version=1,verification_version=1 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
						t.Fatal(err)
					}
					if mode == "pending-otp" {
						if _, err := w.Exec(f.ctx, `UPDATE identity_mfa.otp_factors SET created_at=clock_timestamp(),enrollment_expires_at=clock_timestamp()+interval '5 minutes' WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
							t.Fatal(err)
						}
					}
				}
				state, readErr := requireEmailOTPResetFactors(f.ctx, w, binding, user, profile.version, FactorProfiles{})
				// An expired pending enrollment can never activate, so it does not
				// hold back the reset; the fixture's enrollments expired in 2026-01.
				allowed := mode == "known-empty" || mode == "expired-pending-totp" || mode == "expired-pending-otp" || mode == "advanced" && profile.version == 0
				if allowed {
					wantVersion := uint64(1)
					if mode == "advanced" {
						wantVersion = 2
					}
					if readErr != nil || state.Version() != wantVersion || state.RequireEmailRecovery(binding.TenantID, user) != nil {
						t.Fatal("current known-empty generation denied or changed", state.Version(), readErr)
					}
				} else if !errors.Is(readErr, identity.ForbiddenError{}) || state.Version() != 0 {
					t.Fatal("unknown, active, stale or pending state granted selected recovery", state.Version(), readErr)
				}
				if mode != "missing" {
					locked, err := owner.factorLocked(f.ctx)
					if err != nil || !locked {
						t.Fatal("selected reader did not retain the authoritative row lock", locked, err)
					}
				}
				if mode == "pending-totp" || mode == "pending-otp" || mode == "expired-pending-totp" || mode == "expired-pending-otp" {
					if _, err := readKnownEmptyFactors(f.ctx, w, binding, user, profile.version); err != nil {
						t.Fatal("selected pending denial changed ordinary email-link recovery policy", err)
					}
				}
				_, _ = coordinator.Abort(w, identity.ForbiddenError{})
				if _, err := requireEmailOTPResetFactors(f.ctx, w, binding, user, profile.version, FactorProfiles{}); err == nil {
					t.Fatal("closed Work retained selected recovery authority")
				}
				if mode != "missing" {
					if locked, err := owner.factorLocked(f.ctx); err != nil || locked {
						t.Fatal("closed Work retained its server-side factor lock", locked, err)
					}
				}
			})
		}
	}
}

func TestEmailOTPResetPendingFactorNativePointPlanPostgres(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPFactorUnmanagedHistory())
	if _, err := f.pool.Raw().Exec(f.ctx, emailOTPResetReaderSeedSQL); err != nil {
		t.Fatal(err)
	}
	// An empty pending-OTP index can look cheap even without a complete subject
	// lookup. Populate both tenants so no-match and OTP-only cases must prove
	// their point bound with unrelated pending enrollments present.
	const densePendingOTP = `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 SELECT tenant_id,user_id,'reader-otp-'||user_id,'email',user_id||'@reader.invalid',true,true,1,2,1,'2026-01-01T00:00:00Z'
 FROM identity.users WHERE user_id<>'user-a';
UPDATE identity_mfa.otp_factors SET state=1,identifier_id='reader-otp-'||user_id,identifier_version=1,verification_version=1,created_at=clock_timestamp(),enrollment_expires_at=clock_timestamp()+interval '10 minutes'
 WHERE user_id<>'user-a';
UPDATE identity_mfa.totp_factors SET created_at=clock_timestamp(),enrollment_expires_at=clock_timestamp()+interval '10 minutes'
 WHERE state=1;
ANALYZE identity_mfa.otp_factors; ANALYZE identity.identifiers;`
	if _, err := f.pool.Raw().Exec(f.ctx, densePendingOTP); err != nil {
		t.Fatal("populate dense native pending OTP tenants", err)
	}
	var engine, columns, indexes string
	var totpRows, otpRows, hotRows, pendingOTP, hotPendingOTP int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY table_name,ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name IN('totp_factors','otp_factors')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename IN('totp_factors','otp_factors')),
 (SELECT count(*) FROM identity_mfa.totp_factors),(SELECT count(*) FROM identity_mfa.otp_factors),
 (SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a'),
 (SELECT count(*) FROM identity_mfa.otp_factors WHERE state=1),
 (SELECT count(*) FROM identity_mfa.otp_factors WHERE tenant_id='tenant-a' AND state=1)`).Scan(&engine, &columns, &indexes, &totpRows, &otpRows, &hotRows, &pendingOTP, &hotPendingOTP); err != nil || totpRows != 3001 || otpRows != 3001 || hotRows != 2701 || pendingOTP != 3000 || hotPendingOTP != 2700 {
		t.Fatal("native query context has unexpected volume or pending tenant distribution", totpRows, otpRows, hotRows, pendingOTP, hotPendingOTP, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; TOTP=%d OTP=%d hot-tenant=%d pending-OTP=%d hot-pending-OTP=%d; synthetic retained rows, no production latency claim", engine, columns, indexes, totpRows, otpRows, hotRows, pendingOTP, hotPendingOTP)
	for _, target := range []struct {
		name, tenant, user string
		otp, pending       bool
	}{{"no-match", "tenant-a", "user-a", false, false}, {"totp-match", "tenant-a", "reader-user-1", false, true}, {"sparse-totp", "tenant-sparse", "reader-user-3000", false, true}, {"otp-match", "tenant-a", "user-a", true, true}, {"sparse-otp", "tenant-sparse", "reader-user-3000", true, true}, {"absent-subject", "tenant-a", "absent", false, false}} {
		t.Run(target.name, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal(err)
			}
			if target.otp {
				identifier := "reader-otp-" + target.user
				if target.user == "user-a" {
					identifier = "reader-email"
				}
				if _, err := tx.Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET state=3,encrypted_secret=NULL WHERE tenant_id=$1 AND user_id=$2`, target.tenant, target.user); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(f.ctx, `UPDATE identity_mfa.otp_factors SET state=1,identifier_id=$3,identifier_version=1,verification_version=1,created_at=clock_timestamp(),enrollment_expires_at=clock_timestamp()+interval '10 minutes' WHERE tenant_id=$1 AND user_id=$2`, target.tenant, target.user, identifier); err != nil {
					t.Fatal(err)
				}
			}
			var pending bool
			if err := tx.QueryRow(f.ctx, emailOTPResetPendingFactorsSQL, target.tenant, target.user).Scan(&pending); err != nil || pending != target.pending {
				t.Fatal("point query changed pending-factor selection", pending, target.pending, err)
			}
			values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user)
			t.Logf("SQL=%s bindings=(string,string) OIDs=%v formats=%v; exact Work text/binary encoder profile", emailOTPResetPendingFactorsSQL, oids, formats)
			for sample := 0; sample < 3; sample++ {
				privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), emailOTPResetPendingFactorsSQL, values, oids, formats, 1, 1, 1)
			}
		})
	}
}

const emailOTPResetReaderSeedSQL = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=2700 THEN 'tenant-a' ELSE 'tenant-sparse' END,'reader-user-'||n,'active',1 FROM generate_series(1,3000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':'||purpose),'hex'),tenant_id,purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM identity.users CROSS JOIN (VALUES('identity.password.signup'),('identity.mfa.enable')) p(purpose);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':'||purpose),'hex'),tenant_id,purpose
 FROM identity.users CROSS JOIN (VALUES('identity.password.signup'),('identity.mfa.enable')) p(purpose);
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,1,0,decode(md5(tenant_id||':'||user_id||':identity.password.signup'),'hex'),'identity.password.signup' FROM identity.users;
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES('tenant-a','user-a','reader-email','email','reader@example.invalid',true,true,1,2,1,'2026-01-01T00:00:00Z');
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5('totp:'||tenant_id||':'||user_id),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN user_id='user-a' THEN 3 ELSE 1 END,1,1,'SHA1',6,30,0,'Fixture',CASE WHEN user_id<>'user-a' THEN decode('01','hex') END,
 decode(md5(tenant_id||':'||user_id||':identity.mfa.enable'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z' FROM identity.users;
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5('otp:'||tenant_id||':'||user_id),'hex'),'base64'),'='),'+/','-_'),3,1,1,'email',
 decode(md5(tenant_id||':'||user_id||':identity.mfa.enable'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z' FROM identity.users;
ANALYZE identity_mfa.totp_factors; ANALYZE identity_mfa.otp_factors;`

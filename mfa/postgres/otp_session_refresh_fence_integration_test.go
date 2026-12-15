//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// Only the registered consumer invocation is controlled. Native coordinator,
// migration, factor and recipient rows prove this fence, not authenticated
// session rotation. No OTP challenge store is installed or consumed.
type passwordOTPRefreshFactorProbe struct {
	operation                     identity.FeatureOperation
	descriptor                    kernel.ContributorDescriptor
	record                        session.Session
	pool                          *database.Pool
	mode                          string
	entered, locked               bool
	guardErr, genericErr, lateErr error
	waitErr                       error
	retained                      kernel.Work
}

func (p *passwordOTPRefreshFactorProbe) Descriptor() kernel.ContributorDescriptor {
	return p.descriptor
}
func (p *passwordOTPRefreshFactorProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation}
}
func (*passwordOTPRefreshFactorProbe) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return nil
}
func (*passwordOTPRefreshFactorProbe) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}
func (*passwordOTPRefreshFactorProbe) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.ForbiddenError{}
}

func (p *passwordOTPRefreshFactorProbe) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.entered, p.retained = true, w
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO oauth_signin_factor_probe VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	owner := p
	if p.mode == "foreign-invocation" {
		copied := *p
		owner = &copied
	}
	if p.mode == "deadline-account-lock" {
		other, err := p.pool.Raw().Begin(ctx)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		defer other.Rollback(ctx)
		if _, err := other.Exec(ctx, `SELECT user_id FROM identity.users WHERE tenant_id='tenant-a' AND user_id='user-a' FOR UPDATE NOWAIT`); err != nil {
			return identity.FeatureReceipt{}, err
		}
		bounded, stop := context.WithTimeout(ctx, 100*time.Millisecond)
		defer stop()
		p.guardErr = RequirePasswordOTPSessionRefreshFactor(bounded, w, owner, p.record)
		p.waitErr = bounded.Err()
		return identity.FeatureReceipt{}, p.guardErr
	}
	p.guardErr = RequirePasswordOTPSessionRefreshFactor(ctx, w, owner, p.record)
	if p.guardErr != nil {
		return identity.FeatureReceipt{}, p.guardErr
	}
	factor, _ := p.record.MFAAuthentication().Bindings()
	p.genericErr = RequireOTPSessionFactor(ctx, w, owner, spec.Binding.UserID, factor.FactorID, OTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion})
	p.locked = true
	for _, query := range []string{
		`SELECT user_id FROM identity.users WHERE tenant_id='tenant-a' AND user_id='user-a' FOR UPDATE NOWAIT`,
		`SELECT version FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a' FOR UPDATE NOWAIT`,
		`SELECT factor_id FROM identity_mfa.otp_factors WHERE tenant_id='tenant-a' AND user_id='user-a' FOR UPDATE NOWAIT`,
		`SELECT identifier_id FROM identity.identifiers WHERE tenant_id='tenant-a' AND user_id='user-a' FOR UPDATE NOWAIT`,
	} {
		other, err := p.pool.Raw().Begin(ctx)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		_, err = other.Exec(ctx, query)
		_ = other.Rollback(ctx)
		var locked *pgconn.PgError
		p.locked = p.locked && errors.As(err, &locked) && locked.Code == "55P03"
	}
	var drift string
	switch p.mode {
	case "late-authority":
		drift = `UPDATE identity_mfa.factor_authorities SET version=10 WHERE user_id='user-a'`
	case "late-enrollment":
		drift = `UPDATE identity_mfa.otp_factors SET enrollment_version=8 WHERE user_id='user-a'`
	case "late-recipient":
		drift = `UPDATE identity.identifiers SET verification_version=6 WHERE user_id='user-a'`
	}
	if drift != "" {
		if _, err := w.Exec(ctx, drift); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	p.lateErr = RequirePasswordOTPSessionRefreshFactor(ctx, w, p, p.record)
	// This participant owns no rotation effect. Roll back admitted fences too.
	return identity.FeatureReceipt{}, identity.UnavailableError{}
}

func TestPasswordOTPSessionRefreshFactorNativeWorkPostgres(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPFactorUnmanagedHistory())
	ctx, pool := f.ctx, f.pool
	repository, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	const factorID = "BgYGBgYGBgYGBgYGBgYGBg"
	const seedSQL = `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a','user-a',9,1,decode(repeat('01',16),'hex'),'identity.password.signup');
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES('tenant-a','user-a','otp-recipient','email','otp@example.invalid',true,true,3,2,5,'2026-01-01T00:00:00Z');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(repeat(code,16),'hex'),'tenant-a',purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM (VALUES('03','identity.mfa.enable'),('04','identity.mfa.otp-verify')) p(code,purpose);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(repeat(code,16),'hex'),'tenant-a',purpose
 FROM (VALUES('03','identity.mfa.enable'),('04','identity.mfa.otp-verify')) p(code,purpose);
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,
 created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
 VALUES('tenant-a','user-a','BgYGBgYGBgYGBgYGBgYGBg',2,7,8,'email','otp-recipient',3,5,
 decode(repeat('03',16),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z','2026-01-01T00:01:00Z',decode(repeat('04',16),'hex'),7,8);`
	if _, err := pool.Raw().Exec(ctx, seedSQL); err != nil {
		t.Fatal("seed actual original OTP enrollment and recipient", err)
	}
	snapshot := func() string {
		t.Helper()
		var wire string
		err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.otp_factors f),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY user_id) FROM identity_mfa.factor_authorities a),
 (SELECT jsonb_agg(to_jsonb(i) ORDER BY identifier_id) FROM identity.identifiers i),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY continuation_id) FROM identity_mfa.continuations c))::text`).Scan(&wire)
		if err != nil {
			t.Fatal("snapshot original factor, recipient and child evidence", err)
		}
		return wire
	}
	for _, mode := range []string{"exact", "foreign-invocation", "foreign-tenant", "foreign-actor", "other-session", "other-schema", "other-contributor", "other-contributor-version", "other-event", "other-source-version", "stale-authority", "stale-enrollment", "stale-recipient", "unverified-recipient", "missing-original-factor", "password-TOTP", "late-authority", "late-enrollment", "late-recipient", "deadline-account-lock"} {
		t.Run(mode, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=9 WHERE user_id='user-a'; UPDATE identity_mfa.otp_factors SET enrollment_version=7 WHERE user_id='user-a'; UPDATE identity.identifiers SET version=3,verification_version=5,verified=true,is_primary=true,verification_state=2,verified_at='2026-01-01T00:00:00Z' WHERE user_id='user-a'`); err != nil {
				t.Fatal(err)
			}
			record := passwordMFALocaleFactorSession(t, "otp", factorID, 7, 9)
			binding, feature, life := passwordOTPRefreshFactorScope(t, record)
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding.CommandID, binding.CorrelationID = id, string(id)
			probe := &passwordOTPRefreshFactorProbe{record: record, pool: pool, mode: mode}
			switch mode {
			case "foreign-tenant":
				binding.TenantID = "tenant-b"
			case "foreign-actor":
				binding.ActorID = "other-user"
			case "other-session":
				binding.RecordID = "other-session"
			case "other-schema":
				feature.Operation.SchemaID = "session-update"
				binding.SchemaID = feature.Operation.SchemaID
			case "other-contributor":
				feature.Contributor.Owner = "identity/mfa/postgres"
			case "other-contributor-version":
				feature.Contributor.Version = 2
			case "other-event":
				life.EventType = "session.revoked.v1"
			case "other-source-version":
				life.BeforeVersion++
				life.AfterVersion++
			case "password-TOTP":
				probe.record = passwordMFALocaleFactorSession(t, "totp", factorID, 7, 9)
			case "missing-original-factor":
				probe.record = passwordMFALocaleFactorSession(t, "otp", "BwcHBwcHBwcHBwcHBwcHBw", 7, 9)
			case "stale-authority":
				_, err = pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=10 WHERE user_id='user-a'`)
			case "stale-enrollment":
				_, err = pool.Raw().Exec(ctx, `UPDATE identity_mfa.otp_factors SET enrollment_version=8 WHERE user_id='user-a'`)
			case "stale-recipient":
				_, err = pool.Raw().Exec(ctx, `UPDATE identity.identifiers SET version=4 WHERE user_id='user-a'`)
			case "unverified-recipient":
				_, err = pool.Raw().Exec(ctx, `UPDATE identity.identifiers SET verified=false,is_primary=false,verification_state=1,verified_at=NULL WHERE user_id='user-a'`)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := snapshot()
			probe.operation, probe.descriptor = feature.Operation, feature.Contributor
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: feature.Operation})
			if err != nil {
				t.Fatal(err)
			}
			registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, &signupFactorAudit{}, &signupFactorOutbox{}, probe})
			if mode == "other-contributor" {
				if err == nil || probe.entered || snapshot() != before {
					t.Fatal("foreign native owner was not rejected before Work", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}}})
			if err != nil {
				t.Fatal(err)
			}
			builder, err := audit.NewBuilder(audit.BuilderConfig{})
			if err != nil {
				t.Fatal(err)
			}
			seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: binding.OperationID, Outcome: audit.OutcomeSucceeded,
				Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "session", ID: binding.RecordID},
				Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
				Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "session", "aggregate.id": binding.RecordID, "aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
			if err != nil {
				t.Fatal(err)
			}
			digest, err := kernel.FeatureAuditBindingDigest(binding, feature.Operation, "session", seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "session", Feature: &feature, Lifecycle: &life,
				Audits: []kernel.AuditPlan{{EventType: binding.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
			if err != nil {
				t.Fatal("prepare exact native Work", err)
			}
			reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
			if err != nil {
				t.Fatal(err)
			}
			work, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			defer coordinator.Abort(work, identity.UnavailableError{})
			_, applyErr := coordinator.ApplyFeature(ctx, work, command)
			if _, err := coordinator.Abort(work, applyErr); err == nil {
				t.Fatal("factor-only invocation unexpectedly committed")
			}
			if !probe.entered {
				t.Fatal("did not enter registered consumer", applyErr)
			}
			admitted := mode == "exact" || mode == "late-authority" || mode == "late-enrollment" || mode == "late-recipient"
			if admitted {
				if probe.guardErr != nil || !probe.locked {
					t.Fatal("original factor or its native lock set was not retained", probe.guardErr, probe.locked)
				}
				var invalid identity.InvalidInputError
				if !errors.As(probe.genericErr, &invalid) {
					t.Fatal("incumbent OTP allowlist widened", probe.genericErr)
				}
				if mode == "exact" && probe.lateErr != nil {
					t.Fatal("unchanged final factor check denied", probe.lateErr)
				}
				if mode != "exact" && !errors.Is(probe.lateErr, identity.ForbiddenError{}) {
					t.Fatal("late original factor or recipient drift admitted", probe.lateErr)
				}
			} else if mode == "deadline-account-lock" {
				if !errors.Is(probe.waitErr, context.DeadlineExceeded) || !errors.Is(probe.guardErr, context.DeadlineExceeded) {
					t.Fatal("context deadline during native account lock was flattened", probe.guardErr, probe.waitErr)
				}
			} else if probe.guardErr == nil {
				t.Fatal("wrong Work, profile or current authority admitted")
			}
			if err := RequirePasswordOTPSessionRefreshFactor(ctx, probe.retained, probe, record); err == nil {
				t.Fatal("returned Work retained factor authority")
			}
			if snapshot() != before {
				t.Fatal("refresh fence changed original OTP factor, recipient, generation or child evidence")
			}
			var effects int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM oauth_signin_factor_probe WHERE command_id=$1`, string(id)).Scan(&effects); err != nil || effects != 0 {
				t.Fatal("provisional effect escaped rollback", effects, err)
			}
		})
	}
}

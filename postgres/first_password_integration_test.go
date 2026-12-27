//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgconn"
)

// The real coordinator and kernel own the transaction here. This fixture owns
// only synthetic native material and scoped OTP SQL phases, not password
// hashing, native OTP/authentication or a session. The concrete password
// consumer must prove those separately.
type firstPasswordNativePhase struct {
	firstPasswordMappingPhase
	command identity.Command
	mode    string
	created bool
}

func (p *firstPasswordNativePhase) ValidateFeatureCommand(c identity.Command, _ CommandPlan) error {
	if c != p.command {
		return invalidFirstPassword()
	}
	return nil
}

func (p *firstPasswordNativePhase) AdmitFeaturePreparation(_ context.Context, w Work, command identity.Command) error {
	if _, _, _, err := w.FeatureScope(p); err != nil {
		return err
	}
	return p.ValidateFeatureCommand(command, CommandPlan{})
}

func (p *firstPasswordNativePhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	receipt := identity.FeatureReceipt{Operation: p.FeatureOperations()[0], AfterVersion: 1}
	spec, _ := command.PasswordFirstSetFeature()
	consumption, err := w.OTPConsumption(p)
	if err != nil || consumption.Command != spec.Binding || consumption.Plan.Mode != OTPConsume {
		return identity.FeatureReceipt{}, invalidWork()
	}
	if p.mode == "missing-effect" {
		return receipt, nil
	}
	owner, candidate, intent := FeatureExecutionContributor(p), command, p.intent
	switch p.mode {
	case "reconstructed-command":
		s, metadata := command.PasswordFirstSetFeature()
		hash, code, bearer, custody := command.PasswordFirstSetCustody()
		if !metadata || !custody {
			return identity.FeatureReceipt{}, invalidFirstPassword()
		}
		var err error
		candidate, err = identity.NewFeaturePasswordFirstSetCommand(s, hash, code, bearer)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
	case "foreign-owner":
		owner = &firstPasswordNativePhase{}
	case "changed-intent":
		intent.Credential.ID = "another-password"
	}
	if err := w.CreateFirstPasswordCredential(ctx, owner, candidate, intent); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.created = true
	if p.mode == "duplicate" {
		_ = w.CreateFirstPasswordCredential(ctx, p, command, intent)
		return receipt, nil
	}
	// This native-owned insert is intentionally separate from the kernel
	// reference. Its failure must roll back BOTH through the sole Work.
	n, err := w.Exec(ctx, `INSERT INTO public.identity_test_first_password(tenant_id,user_id,credential_id,command_id) VALUES($1,$2,$3,$4)`, string(intent.Credential.TenantID), string(intent.Credential.UserID), string(intent.Credential.ID), string(w.state.binding.CommandID))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 || p.mode == "native-failure" {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	return receipt, nil
}

func (p *firstPasswordNativePhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	if p.mode == "final-check-failure" {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_test_first_password WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3 AND command_id=$4)`, string(p.intent.Credential.TenantID), string(p.intent.Credential.UserID), string(p.intent.Credential.ID), string(w.state.binding.CommandID))
	if err != nil {
		return err
	}
	defer rows.Close()
	var exists bool
	if !rows.Next() || rows.Scan(&exists) != nil || rows.Next() || rows.Err() != nil || !exists {
		return identity.ForbiddenError{}
	}
	return nil
}

func TestFirstPasswordCreationPostgres(t *testing.T) {
	ctx, pool, repo := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_first_password(tenant_id text,user_id text,credential_id text,command_id text UNIQUE,PRIMARY KEY(tenant_id,user_id))`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_first_password_otp(tenant_id text NOT NULL,challenge_id text PRIMARY KEY,command_id text UNIQUE NOT NULL,state text NOT NULL,fingerprint bytea,attempt_id text,generation numeric,version numeric NOT NULL,expiry timestamptz NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"commit", "missing-user", "banned", "stale-user-authority", "stale-identifier-authority", "stale-credential-authority", "existing-enabled", "existing-disabled", "existing-expired", "existing-other-password", "existing-nonpassword-target", "existing-material", "missing-effect", "reconstructed-command", "foreign-owner", "changed-intent", "duplicate", "native-failure", "audit-failure", "outbox-failure", "final-check-failure"} {
		t.Run(mode, func(t *testing.T) {
			intent := firstPasswordIntentFixture()
			user, err := identity.NewSubjectID()
			if err != nil {
				t.Fatal(err)
			}
			intent.Credential.UserID = identity.UserID(user)
			p := &firstPasswordNativePhase{firstPasswordMappingPhase: firstPasswordMappingPhase{firstPasswordGenericPhase: &firstPasswordGenericPhase{}, intent: intent}, mode: mode}
			s := firstPasswordSpecFixture(t, intent)
			s.Binding.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			p.command = firstPasswordKernelCommand(t, s)
			otp := &firstPasswordKernelOTPPhase{command: p.command}
			b := s.Binding
			status, userEpoch, identifierEpoch, credentialEpoch := "active", "7", "11", "13"
			switch mode {
			case "banned":
				status = "banned"
			case "stale-user-authority":
				userEpoch = "8"
			case "stale-identifier-authority":
				identifierEpoch = "12"
			case "stale-credential-authority":
				credentialEpoch = "14"
			}
			if mode != "missing-user" {
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version) VALUES($1,$2,$3,101,$4::numeric,$5::numeric,$6::numeric)`, string(b.TenantID), string(b.UserID), status, userEpoch, identifierEpoch, credentialEpoch); err != nil {
					t.Fatal(err)
				}
			}
			priorReference := mode == "existing-enabled" || mode == "existing-disabled" || mode == "existing-expired" || mode == "existing-other-password" || mode == "existing-nonpassword-target"
			if priorReference {
				id, kind, owner, enabled := b.RecordID, int16(1), "identity/password", mode != "existing-disabled"
				var expiry *time.Time
				if mode == "existing-other-password" {
					id = "retained-other-password"
				}
				if mode == "existing-nonpassword-target" {
					kind, owner = 2, "passkey"
				}
				if mode == "existing-expired" {
					past := time.Now().UTC().Add(-time.Hour)
					expiry = &past
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled,expires_at) VALUES($1,$2,$3,$4,$5,9,$6,$7)`, string(b.TenantID), string(b.UserID), id, kind, owner, enabled, expiry); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "existing-material" {
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_first_password(tenant_id,user_id,credential_id,command_id) VALUES($1,$2,'prior','prior')`, string(b.TenantID), string(b.UserID)); err != nil {
					t.Fatal(err)
				}
			}
			auditing := &anonymousCreationAuditPhase{recoveryAuditPhase: recoveryAuditPhase{domainAuditPhase: domainAuditPhase{fail: mode == "audit-failure"}}}
			outbox := &recoveryLifecyclePhase{domainLifecyclePhase: domainLifecyclePhase{fail: mode == "outbox-failure"}}
			registry, err := NewContributorRegistry([]Contributor{repo, auditing, outbox, p, otp})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
			if err != nil {
				t.Fatal(err)
			}
			_, _, plan := featurePlanFixture(t)
			r := FirstPasswordRegistration()
			plan.Contributors, plan.Feature, plan.SubjectType = registry.Descriptors(), &r, "credential"
			plan.Lifecycle = &LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}
			_, otpPlan := otpPlanFixture(t)
			plan.OTP = otpPlan.OTP
			plan.OTP.AttemptID, plan.OTP.ChallengeID = string(b.CommandID), string(b.CommandID)
			otp.plan = *plan.OTP
			plan.Audits[0].EventType, plan.Audits[0].RetentionClass = "identity.password.set", "protected"
			seed, err := securityMutationAudit(ctx, b, 0, 1, time.Now().UTC().Truncate(time.Microsecond), "committed", plan.Audits[0].EventType, plan.SubjectType, b.RecordID, "protected", true)
			if err != nil {
				t.Fatal(err)
			}
			plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(b, r.Operation, plan.SubjectType, seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err = coordinator.PrepareOTPReservationPlan(b, p.command, plan)
			if err != nil {
				t.Fatal("first-password preparation", err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_first_password_otp(tenant_id,challenge_id,command_id,state,version,expiry) VALUES($1,$2,$3,'issued',1,clock_timestamp()+interval '1 minute')`, string(b.TenantID), plan.OTP.ChallengeID, string(b.CommandID)); err != nil {
				t.Fatal(err)
			}
			reservation, _, err := coordinator.ReserveOTPCommand(ctx, b, p.command, plan)
			if err != nil {
				t.Fatal(err)
			}
			work, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			result, applyErr := coordinator.ApplyFeature(ctx, work, p.command)
			if mode == "commit" && applyErr == nil {
				probe, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, lockErr := probe.Exec(ctx, `SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR SHARE NOWAIT`, string(b.TenantID), string(b.UserID))
				rollbackErr := probe.Rollback(ctx)
				var locked *pgconn.PgError
				if !errors.As(lockErr, &locked) || locked.Code != "55P03" || rollbackErr != nil {
					t.Fatal("first-password creator did not retain exclusive user lock")
				}
			}
			if applyErr != nil {
				result, err = coordinator.Abort(work, applyErr)
			} else {
				result, err = coordinator.Commit(work, result)
			}
			success := mode == "commit"
			if success && (err != nil || result.Outcome != identity.CommitOutcomeCommitted) {
				t.Fatal("initial password did not commit", err, applyErr)
			}
			if !success && result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("invalid initial password escaped transaction")
			}
			var refs, material, audits, lifecycle int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2),(SELECT count(*) FROM public.identity_test_first_password WHERE tenant_id=$1 AND user_id=$2),(SELECT count(*) FROM public.identity_test_audits WHERE command_id=$3 AND succeeded),(SELECT count(*) FROM public.identity_test_lifecycle WHERE command_id=$3)`, string(b.TenantID), string(b.UserID), string(b.CommandID)).Scan(&refs, &material, &audits, &lifecycle); err != nil {
				t.Fatal(err)
			}
			wantRefs, wantMaterial := 0, 0
			if success || priorReference {
				wantRefs = 1
			}
			if success || mode == "existing-material" {
				wantMaterial = 1
			}
			if refs != wantRefs || material != wantMaterial || success && (audits != 1 || lifecycle != 1) || !success && (audits != 0 || lifecycle != 0) {
				t.Fatal("initial reference/material/audit/outbox lost atomicity", refs, material, audits, lifecycle)
			}
			var otpState string
			wantOTPState := "released"
			if success {
				wantOTPState = "finalized"
			} else if mode == "audit-failure" {
				// The same persistent writer failure also prevents Abort from
				// committing its terminal audit. Rollback removes the protected
				// effects, but cannot manufacture release or a terminal receipt.
				wantOTPState = "reserved"
				if err == nil || result.Outcome != identity.CommitOutcomeUnknown {
					t.Fatal("persistent audit failure fabricated a known terminal result", result.Outcome, err)
				}
				raw, decodeErr := base64.RawURLEncoding.DecodeString(string(b.CommandID))
				if decodeErr != nil {
					t.Fatal(decodeErr)
				}
				var pending bool
				if err := pool.Raw().QueryRow(ctx, `SELECT state='pending' AND result IS NULL FROM identity.commands WHERE command_id=$1`, raw).Scan(&pending); err != nil || !pending {
					t.Fatal("audit failure lost original pending command", err)
				}
			}
			if err := pool.Raw().QueryRow(ctx, `SELECT state FROM public.identity_test_first_password_otp WHERE command_id=$1`, string(b.CommandID)).Scan(&otpState); err != nil || otpState != wantOTPState {
				t.Fatal("OTP consumption escaped the original first-password transaction", otpState, err)
			}
			if mode == "duplicate" || mode == "native-failure" || mode == "existing-material" || mode == "audit-failure" || mode == "outbox-failure" || mode == "final-check-failure" {
				if !p.created {
					t.Fatal("rollback control never reached real reference creation", applyErr)
				}
			}
			if success {
				current, err := repo.GetCredentialAuthority(ctx, identity.CredentialAuthorityQuery{TenantID: b.TenantID, UserID: b.UserID, CredentialID: intent.Credential.ID})
				if err != nil || current.Credential != intent.Credential || !current.Enabled || !current.ExpiresAt.IsZero() || current.User.Version != 101 || current.AuthorityVersion != intent.Authority.CredentialAuthorityVersion {
					t.Fatal("initial creation changed existing authority", err)
				}
				replayReservation, replay, replayErr := coordinator.ReserveOTPCommand(ctx, b, p.command, plan)
				if replayErr != nil || replayReservation.state != nil || replay.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("same-command retry lost original journal result", replayErr)
				}
				// A different command cannot use another reference ID to classify
				// the winner as a fresh passwordless account.
				loserSpec := s
				loserSpec.Binding.CommandID, err = identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				p.intent.Credential.ID = "losing-password"
				loserSpec.Binding.RecordID = string(p.intent.Credential.ID)
				loserSpec.Fields, err = FirstPasswordFields(p.intent)
				if err != nil {
					t.Fatal(err)
				}
				p.command = firstPasswordKernelCommand(t, loserSpec)
				otp.command = p.command
				loserPlan := plan
				loserPlan.OTP = cloneOTPPlan(plan.OTP)
				loserPlan.OTP.AttemptID, loserPlan.OTP.ChallengeID = string(loserSpec.Binding.CommandID), string(loserSpec.Binding.CommandID)
				otp.plan = *loserPlan.OTP
				seed, err = securityMutationAudit(ctx, loserSpec.Binding, 0, 1, time.Now().UTC().Truncate(time.Microsecond), "committed", plan.Audits[0].EventType, plan.SubjectType, loserSpec.Binding.RecordID, "protected", true)
				if err != nil {
					t.Fatal(err)
				}
				loserPlan.Audits = append([]AuditPlan(nil), plan.Audits...)
				loserPlan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(loserSpec.Binding, r.Operation, plan.SubjectType, seed)
				if err != nil {
					t.Fatal(err)
				}
				loserPlan, err = coordinator.PrepareOTPReservationPlan(loserSpec.Binding, p.command, loserPlan)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_first_password_otp(tenant_id,challenge_id,command_id,state,version,expiry) VALUES($1,$2,$3,'issued',1,clock_timestamp()+interval '1 minute')`, string(loserSpec.Binding.TenantID), loserPlan.OTP.ChallengeID, string(loserSpec.Binding.CommandID)); err != nil {
					t.Fatal(err)
				}
				loserReservation, _, err := coordinator.ReserveOTPCommand(ctx, loserSpec.Binding, p.command, loserPlan)
				if err != nil {
					t.Fatal(err)
				}
				loserWork, err := coordinator.Begin(ctx, loserReservation)
				if err != nil {
					t.Fatal(err)
				}
				_, loserErr := coordinator.ApplyFeature(ctx, loserWork, p.command)
				if loserErr == nil {
					_, _ = coordinator.Abort(loserWork, identity.ConflictError{})
					t.Fatal("losing command created another initial password")
				}
				_, _ = coordinator.Abort(loserWork, loserErr)
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND kind=1`, string(b.TenantID), string(b.UserID)).Scan(&refs); err != nil || refs != 1 {
					t.Fatal("losing command changed winning password", err)
				}
			}
		})
	}
}

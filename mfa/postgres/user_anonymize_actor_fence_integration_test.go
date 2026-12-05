//go:build integration

package mfapostgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// The controlled password participant proves original native invocation scope,
// actor-factor selection and rollback using actual MFA rows. Password/session
// authentication and the complete cross-owner journey remain Reference proof.
type userAnonymizeActorFactorInvocation struct {
	op             identity.FeatureOperation
	original       identity.Command
	factorID       string
	foreignOwner   bool
	retained       kernel.Work
	command        identity.Command
	applied, final bool
}

func (*userAnonymizeActorFactorInvocation) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password.reauthentication", Version: 1}
}

func (p *userAnonymizeActorFactorInvocation) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.op}
}

func (*userAnonymizeActorFactorInvocation) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return nil
}

func (*userAnonymizeActorFactorInvocation) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func (p *userAnonymizeActorFactorInvocation) check(ctx context.Context, w kernel.Work, command identity.Command) error {
	owner := p
	if p.foreignOwner {
		copy := *p
		owner = &copy
	}
	return RequireUserAnonymizeProofActorTOTP(ctx, w, owner, command, p.original, p.factorID, TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1})
}

func (p *userAnonymizeActorFactorInvocation) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.retained, p.command = w, command
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO oauth_signin_factor_probe VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.check(ctx, w, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: p.op, AfterVersion: 1}, nil
}

func (p *userAnonymizeActorFactorInvocation) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.check(ctx, w, command); err != nil {
		return err
	}
	p.final = true
	return nil
}

func TestUserAnonymizeProofActorTOTPNativeWork(t *testing.T) {
	ctx, pool, repository := newOAuthSigninFactorStore(t)
	if _, err := pool.Raw().Exec(ctx, totpFactorSQL); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	seedContext, cancelSeed := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancelSeed)
	seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "actor-admin", now)
	seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "target-user", now)
	var actorFactor, targetFactor string
	if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='actor-admin'`).Scan(&actorFactor); err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='target-user'`).Scan(&targetFactor); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"current administrator", "target factor", "foreign invocation", "stale factor authority", "stale enrollment", "withdrawn enrollment", "inactive administrator"} {
		t.Run(mode, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='active' WHERE tenant_id='tenant-a';
UPDATE identity_mfa.factor_authorities SET version=1,active_factors=1;
UPDATE identity_mfa.totp_factors SET state=2,enrollment_version=1,encrypted_secret=decode('01','hex'),confirmed_at=created_at`); err != nil {
				t.Fatal(err)
			}
			spec, original, registration, life := userAnonymizeActorFactorFixture(t)
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			spec.Binding.CommandID, spec.Binding.RecordID, spec.Binding.CorrelationID = id, string(id), string(id)
			command := userAnonymizeActorFactorProof(t, spec)
			owner := &userAnonymizeActorFactorInvocation{op: registration.Operation, original: original, factorID: actorFactor, foreignOwner: mode == "foreign invocation"}
			var mutation string
			switch mode {
			case "target factor":
				owner.factorID = targetFactor
			case "stale factor authority":
				mutation = `UPDATE identity_mfa.factor_authorities SET version=2 WHERE tenant_id='tenant-a' AND user_id='actor-admin'`
			case "stale enrollment":
				mutation = `UPDATE identity_mfa.totp_factors SET enrollment_version=2 WHERE tenant_id='tenant-a' AND user_id='actor-admin'`
			case "withdrawn enrollment":
				mutation = `UPDATE identity_mfa.totp_factors SET state=3,encrypted_secret=NULL,last_step=NULL WHERE tenant_id='tenant-a' AND user_id='actor-admin'`
			case "inactive administrator":
				mutation = `UPDATE identity.users SET status='suspended' WHERE tenant_id='tenant-a' AND user_id='actor-admin'`
			}
			if mutation != "" {
				if _, err := pool.Raw().Exec(ctx, mutation); err != nil {
					t.Fatal(err)
				}
			}
			registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, &signupFactorAudit{}, &signupFactorOutbox{}, owner})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}}})
			if err != nil {
				t.Fatal(err)
			}
			builder, err := audit.NewBuilder(audit.BuilderConfig{})
			if err != nil {
				t.Fatal(err)
			}
			binding := spec.Binding
			seed, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: binding.OperationID, Outcome: audit.OutcomeSucceeded,
				Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "proof", ID: binding.RecordID},
				Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
				Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "proof", "aggregate.id": binding.RecordID,
					"aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
			if err != nil {
				t.Fatal(err)
			}
			digest, err := kernel.FeatureAuditBindingDigest(binding, registration.Operation, "proof", seed)
			if err != nil {
				t.Fatal(err)
			}
			declaration := kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "proof", Feature: &registration, Lifecycle: &life,
				Audits: []kernel.AuditPlan{{EventType: binding.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}
			plan, err := coordinator.PrepareCommandPlan(binding, command, declaration)
			if err != nil {
				t.Fatal(err)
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
			result, applyErr := coordinator.ApplyFeature(ctx, work, command)
			if applyErr == nil {
				result, err = coordinator.Commit(work, result)
			} else {
				result, err = coordinator.Abort(work, applyErr)
			}
			if owner.command != command {
				t.Fatal("original invocation not exercised", applyErr, err)
			}
			success := mode == "current administrator"
			if success && (err != nil || result.Outcome != identity.CommitOutcomeCommitted || !owner.applied || !owner.final) {
				t.Fatal("current original administrator factor denied", result.Outcome, applyErr, err)
			}
			if !success && (result.Outcome == identity.CommitOutcomeCommitted || owner.applied || owner.final || applyErr == nil) {
				t.Fatal("foreign or stale administrator factor admitted", result.Outcome, applyErr, err)
			}
			if err := owner.check(ctx, owner.retained, command); err == nil {
				t.Fatal("closed native Work retained MFA authority")
			}
			var count int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM oauth_signin_factor_probe WHERE command_id=$1`, string(id)).Scan(&count); err != nil {
				t.Fatal(err)
			}
			want := 0
			if success {
				want = 1
			}
			if count != want {
				t.Fatal("factor refusal failed to roll back provisional effects", count, want)
			}
		})
	}
}

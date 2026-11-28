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
)

// The controlled consumer invokes the real factor fence inside the existing
// coordinator. It does not enroll an administrator or enforce sign-in policy.
type ssoRecoveryGuardProbe struct {
	operation identity.FeatureOperation
	factorID  string
	withdraw  bool
	checks    int
	guardErr  error
	retained  kernel.Work
}

func (*ssoRecoveryGuardProbe) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.enforcement", Version: 1}
}

func (p *ssoRecoveryGuardProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation}
}

func (*ssoRecoveryGuardProbe) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return nil
}

func (*ssoRecoveryGuardProbe) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func (p *ssoRecoveryGuardProbe) check(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.checks++
	p.guardErr = RequireSSOEnforcementRecoveryTOTP(ctx, w, p, command, "actor-admin", p.factorID,
		TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1})
	return p.guardErr
}

func (p *ssoRecoveryGuardProbe) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.retained = w
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO oauth_signin_factor_probe VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.check(ctx, w, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.withdraw {
		if _, err := w.Exec(ctx, `UPDATE identity_mfa.totp_factors SET state=3,encrypted_secret=NULL,last_step=NULL
WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, string(spec.Binding.TenantID), string(spec.Binding.UserID), p.factorID); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	_, _, life, err := w.FeatureScope(p)
	return identity.FeatureReceipt{Operation: p.operation, BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion}, err
}

func (p *ssoRecoveryGuardProbe) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	return p.check(ctx, w, command)
}

func TestSSOEnforcementRecoveryTOTPUsesOriginalFactorThroughCommitPostgres(t *testing.T) {
	ctx, pool, repository := newOAuthSigninFactorStore(t)
	if _, err := pool.Raw().Exec(ctx, totpFactorSQL); err != nil {
		t.Fatal("install native TOTP schema", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	seedContext, stopSeed := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(stopSeed)
	seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "actor-admin", now)
	seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "target-user", now)
	var originalFactor, foreignFactor string
	for _, selection := range []struct {
		user string
		id   *string
	}{{"actor-admin", &originalFactor}, {"target-user", &foreignFactor}} {
		if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2`, "tenant-a", selection.user).Scan(selection.id); err != nil {
			t.Fatal("read real fixture factor", err)
		}
	}
	for _, tc := range []struct {
		name            string
		factor          string
		organization    string
		storedAuthority int
		storedVersion   int
		withdraw        bool
		wantChecks      int
		commit          bool
	}{
		{"current", originalFactor, "organization-one", 1, 1, false, 2, true},
		{"foreign factor", foreignFactor, "organization-one", 1, 1, false, 1, false},
		{"foreign organization", originalFactor, "organization-two", 1, 1, false, 1, false},
		{"stale generation", originalFactor, "organization-one", 2, 1, false, 1, false},
		{"stale enrollment", originalFactor, "organization-one", 1, 2, false, 1, false},
		{"withdrawn before final commit", originalFactor, "organization-one", 1, 1, true, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=$1,active_factors=1 WHERE tenant_id='tenant-a' AND user_id='actor-admin'`, tc.storedAuthority); err != nil {
				t.Fatal("set original factor authority fixture", err)
			}
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.totp_factors SET state=2,enrollment_version=$1,encrypted_secret=decode('01','hex'),confirmed_at=created_at WHERE tenant_id='tenant-a' AND user_id='actor-admin'`, tc.storedVersion); err != nil {
				t.Fatal("set original factor enrollment fixture", err)
			}
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			operation := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.enforcement.update", SchemaID: "identity.sso.enforcement.update.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser}
			binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "actor-admin", ActorID: "actor-admin", ActorKind: authorization.SubjectUser, RecordID: "organization-one", OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, PolicyID: "sso-enforce", PolicyVersion: 1, CorrelationID: string(id)}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: []identity.FeatureField{
				{Name: "sso.enforcement.recovery.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: tc.organization}},
				{Name: "sso.enforcement.recovery.user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "actor-admin"}},
				{Name: "sso.enforcement.recovery.factor", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: tc.factor}},
				{Name: "sso.enforcement.recovery.enrollment-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
				{Name: "sso.enforcement.recovery.factor-authority-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
			}})
			if err != nil {
				t.Fatal("construct exact SSO command fixture", err)
			}
			probe := &ssoRecoveryGuardProbe{operation: operation, factorID: tc.factor, withdraw: tc.withdraw}
			registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, &signupFactorAudit{}, &signupFactorOutbox{}, probe})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}}})
			if err != nil {
				t.Fatal(err)
			}
			life := kernel.LifecyclePlan{EventType: "sso.enforcement.updated.v1", BeforeVersion: 1, AfterVersion: 2}
			builder, err := audit.NewBuilder(audit.BuilderConfig{})
			if err != nil {
				t.Fatal(err)
			}
			seed, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
				Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "organization", ID: binding.RecordID},
				Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
				Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "organization", "aggregate.id": binding.RecordID, "aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "protected"}})
			if err != nil {
				t.Fatal(err)
			}
			digest, err := kernel.FeatureAuditBindingDigest(binding, operation, "organization", seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "organization", Feature: &kernel.FeatureRegistration{Contributor: probe.Descriptor(), Operation: operation}, Lifecycle: &life,
				Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
			if err != nil {
				t.Fatal("prepare exact protected SSO work", err)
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
			result, err := coordinator.ApplyFeature(ctx, work, command)
			if err != nil {
				result, err = coordinator.Abort(work, err)
			} else {
				result, err = coordinator.Commit(work, result)
			}
			if probe.checks != tc.wantChecks {
				t.Fatal("fixture did not reach the expected native factor fence", probe.checks, err)
			}
			if tc.commit {
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("exact current TOTP authority did not permit protected Work", result.Outcome, err)
				}
			} else {
				var invalid identity.InvalidInputError
				denied := errors.Is(probe.guardErr, identity.ForbiddenError{})
				if tc.organization != binding.RecordID {
					denied = errors.As(probe.guardErr, &invalid)
				}
				if result.Outcome == identity.CommitOutcomeCommitted || !denied {
					t.Fatal("a substituted or withdrawn factor escaped the guard", result.Outcome, probe.guardErr, err)
				}
			}
			if err := RequireSSOEnforcementRecoveryTOTP(ctx, probe.retained, probe, command, "actor-admin", tc.factor, TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1}); err == nil {
				t.Fatal("closed Work retained recovery factor authority")
			}
			var effects, expectedEffects int
			if tc.commit {
				expectedEffects = 1
			}
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM oauth_signin_factor_probe WHERE command_id=$1`, string(id)).Scan(&effects); err != nil || effects != expectedEffects {
				t.Fatal("guard refusal failed to roll back the provisional effect", effects, err)
			}
			if tc.withdraw {
				var active bool
				if err := pool.Raw().QueryRow(ctx, `SELECT state=2 AND encrypted_secret IS NOT NULL FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, "tenant-a", "actor-admin", originalFactor).Scan(&active); err != nil || !active {
					t.Fatal("aborted enforcement Work did not restore its provisional factor state", err)
				}
			}
		})
	}
}

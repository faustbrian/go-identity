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

// ownerTransferFactorProbe calls RequireOwnerTransferFactors from a real
// registered organization invocation; the coordinator and factor rows are
// real, and the probe always aborts.
type ownerTransferFactorProbe struct {
	operation identity.FeatureOperation
	entered   bool
	guardErr  error
}

func (*ownerTransferFactorProbe) Descriptor() kernel.ContributorDescriptor {
	return organizationMembershipDescriptor()
}
func (p *ownerTransferFactorProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation}
}
func (*ownerTransferFactorProbe) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return nil
}
func (*ownerTransferFactorProbe) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}
func (p *ownerTransferFactorProbe) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.entered = true
	p.guardErr = RequireOwnerTransferFactors(ctx, w, p, command, 1, 1)
	return identity.FeatureReceipt{}, identity.UnavailableError{}
}
func (*ownerTransferFactorProbe) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.ForbiddenError{}
}

func TestRequireOwnerTransferFactorsFencesSubjectsPostgres(t *testing.T) {
	ctx, pool, repository := newOAuthSigninFactorStore(t)
	if _, err := pool.Raw().Exec(ctx, totpFactorSQL); err != nil {
		t.Fatal("install native TOTP schema", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	seedContext, stopSeed := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(stopSeed)
	// Both subjects get a real enrolled factor; the actor's count is then
	// emptied, as a single-factor owner's is.
	seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "a-target", now)
	seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "z-owner", now)
	transfer := identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.owner-transfer", SchemaID: "organization-membership", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	for _, mode := range []string{"enrolled target", "non-transfer operation", "enrolled actor", "target generation moved"} {
		t.Run(mode, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=1,active_factors=CASE WHEN user_id='z-owner' THEN 0 ELSE 1 END WHERE user_id IN('z-owner','a-target')`); err != nil {
				t.Fatal("restore factor fixture", err)
			}
			operation, target := transfer, identity.UserID("a-target")
			switch mode {
			case "non-transfer operation":
				operation = identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.archive", SchemaID: "organization-lifecycle", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
				target = "z-owner"
			case "enrolled actor":
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=1 WHERE user_id='z-owner'`); err != nil {
					t.Fatal(err)
				}
			case "target generation moved":
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=2 WHERE user_id='a-target'`); err != nil {
					t.Fatal(err)
				}
			}
			probe := &ownerTransferFactorProbe{operation: operation}
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: target, ActorID: "z-owner", ActorKind: authorization.SubjectUser, RecordID: "AQEBAQEBAQEBAQEBAQEBAQ", OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: 1, PolicyID: "organization", PolicyVersion: 1, CorrelationID: string(id)}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: []identity.FeatureField{
				{Name: "action-primary.actor-factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
				{Name: "action-primary.target-factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
			}})
			if err != nil {
				t.Fatal("construct exact invocation", err)
			}
			registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, &signupFactorAudit{}, &signupFactorOutbox{}, probe})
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
			seed, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
				Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "z-owner"}, Subject: audit.SubjectInput{Type: "organization", ID: binding.RecordID},
				Context: audit.ContextInput{TenantID: "tenant-a", CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
				Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "organization", "aggregate.id": binding.RecordID, "aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "protected"}})
			if err != nil {
				t.Fatal(err)
			}
			digest, err := kernel.FeatureAuditBindingDigest(binding, operation, "organization", seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "organization", Feature: &kernel.FeatureRegistration{Contributor: probe.Descriptor(), Operation: operation}, Lifecycle: &kernel.LifecyclePlan{EventType: "organization.owner-transferred.v1", BeforeVersion: 1, AfterVersion: 2},
				Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
			if err != nil {
				t.Fatal("prepare registered Work", err)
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
				t.Fatal("controlled factor-only Work unexpectedly committed")
			}
			if !probe.entered {
				t.Fatal("fixture did not enter the registered organization consumer", applyErr)
			}
			if mode == "enrolled target" {
				if probe.guardErr != nil {
					t.Fatal("a single-factor owner could not fence an enrolled target", probe.guardErr)
				}
				return
			}
			var invalid identity.InvalidInputError
			if probe.guardErr == nil || !errors.As(probe.guardErr, &invalid) && !errors.Is(probe.guardErr, identity.ForbiddenError{}) && !errors.Is(probe.guardErr, identity.ConflictError{}) {
				t.Fatal("the transfer factor fence admitted a refused case", mode, probe.guardErr)
			}
		})
	}
}

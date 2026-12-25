//go:build integration

package mfapostgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// securityKeyRotationProbe stands in for the session store's rotation owner:
// the coordinator, account, factor-authority and security-key tables are
// native, and only the consumer invocation is controlled.
type securityKeyRotationProbe struct {
	operation  identity.FeatureOperation
	descriptor kernel.ContributorDescriptor
	factorID   string
	state      SecurityKeySessionFactorState
	entered    bool
	fenceErr   error
}

func (p *securityKeyRotationProbe) Descriptor() kernel.ContributorDescriptor { return p.descriptor }
func (p *securityKeyRotationProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation}
}
func (*securityKeyRotationProbe) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return nil
}
func (*securityKeyRotationProbe) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}
func (*securityKeyRotationProbe) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.ForbiddenError{}
}
func (p *securityKeyRotationProbe) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.entered = true
	spec, _ := command.Feature()
	p.fenceErr = RequireSecurityKeySessionFactor(ctx, w, p, spec.Binding.UserID, p.factorID, p.state)
	return identity.FeatureReceipt{}, p.fenceErr
}

// A security-key session's rotation Work admits the confirmed factor at its
// recorded row version and account generation, and refuses it after a
// generation bump or after the factor is removed.
func TestSecurityKeySessionRotationFencePostgres(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newSecurityKeyEnrollmentFixture(t)
	f.signin(t, signer, []byte("rotating-security-key"), []string{"security-key"})
	ctx, pool := f.ctx, f.pool
	var factorID, row, generation string
	if err := pool.Raw().QueryRow(ctx, `SELECT f.factor_id,f.row_version::text,a.version::text FROM identity_mfa.security_key_factors f
 JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id) WHERE f.tenant_id='tenant-a' AND f.user_id='user-a'`).Scan(&factorID, &row, &generation); err != nil {
		t.Fatal(err)
	}
	enrollment, _ := strconv.ParseUint(row, 10, 64)
	authority, _ := strconv.ParseUint(generation, 10, 64)
	repository, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	operation := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.refresh", SchemaID: "session-refresh", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	feature := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}, Operation: operation}
	run := func(t *testing.T) *securityKeyRotationProbe {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser,
			OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: 1, RecordID: "security-key-session", PolicyID: "session-policy", PolicyVersion: 1, CorrelationID: string(id)}
		life := kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: 3, AfterVersion: 4}
		probe := &securityKeyRotationProbe{operation: operation, descriptor: feature.Contributor, factorID: factorID,
			state: SecurityKeySessionFactorState{EnrollmentVersion: enrollment, AuthorityVersion: authority}}
		command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation})
		if err != nil {
			t.Fatal(err)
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
		seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
			Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "session", ID: binding.RecordID},
			Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
			Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "session", "aggregate.id": binding.RecordID,
				"aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
		if err != nil {
			t.Fatal(err)
		}
		digest, err := kernel.FeatureAuditBindingDigest(binding, operation, "session", seed)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "session", Feature: &feature, Lifecycle: &life,
			Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
		if err != nil {
			t.Fatal("prepare rotation Work", err)
		}
		reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
		if err != nil {
			t.Fatal(err)
		}
		work, err := coordinator.Begin(ctx, reservation)
		if err != nil {
			t.Fatal(err)
		}
		_, applyErr := coordinator.ApplyFeature(ctx, work, command)
		_, _ = coordinator.Abort(work, errors.Join(applyErr, identity.UnavailableError{}))
		if !probe.entered {
			t.Fatal("rotation consumer was not invoked", applyErr)
		}
		return probe
	}
	t.Run("confirmed factor at its generation", func(t *testing.T) {
		if probe := run(t); probe.fenceErr != nil {
			t.Fatal("rotation refused the current confirmed security key", probe.fenceErr)
		}
	})
	forbidden := func(err error) bool {
		var denied identity.ForbiddenError
		return errors.As(err, &denied)
	}
	t.Run("factor generation bumped", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
			t.Fatal(err)
		}
		// Restore the generation even when the row fails, so the next row
		// starts from the seeded state.
		t.Cleanup(func() {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version-1 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
				t.Error(err)
			}
		})
		if probe := run(t); !forbidden(probe.fenceErr) {
			t.Fatal("rotation admitted a security-key session after a factor generation bump", probe.fenceErr)
		}
	})
	t.Run("factor removed", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity_mfa.security_key_factors WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
			t.Fatal(err)
		}
		if probe := run(t); !forbidden(probe.fenceErr) {
			t.Fatal("rotation admitted a security-key session whose factor was removed", probe.fenceErr)
		}
	})
}

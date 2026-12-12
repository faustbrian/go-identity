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

// The controlled consumer supplies only the invocation. The coordinator and
// TOTP/account rows are real; this does not authenticate or revoke a device.
type trustedDeviceRevokeFactorProbe struct {
	operation  identity.FeatureOperation
	descriptor kernel.ContributorDescriptor
	factorID   string
	foreign    bool
	checkOTP   bool
	entered    bool
	guardErr   error
	otpErr     error
	retained   kernel.Work
}

func (p *trustedDeviceRevokeFactorProbe) Descriptor() kernel.ContributorDescriptor {
	return p.descriptor
}

func (p *trustedDeviceRevokeFactorProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation}
}

func (*trustedDeviceRevokeFactorProbe) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return nil
}

func (*trustedDeviceRevokeFactorProbe) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func (p *trustedDeviceRevokeFactorProbe) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.entered, p.retained = true, w
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO oauth_signin_factor_probe VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	owner := p
	if p.foreign {
		copy := *p
		owner = &copy
	}
	p.guardErr = RequireTOTPSessionFactor(ctx, w, owner, spec.Binding.UserID, p.factorID,
		TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1})
	if p.guardErr != nil {
		return identity.FeatureReceipt{}, p.guardErr
	}
	if p.checkOTP {
		p.otpErr = RequireOTPSessionFactor(ctx, w, owner, spec.Binding.UserID, p.factorID,
			OTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1})
	}
	// This test owns no device effect. Abort even an admitted factor fence.
	return identity.FeatureReceipt{}, identity.UnavailableError{}
}

func (*trustedDeviceRevokeFactorProbe) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.ForbiddenError{}
}

func TestTrustedDeviceRevokeTOTPSessionFactorUsesExactNativeWorkPostgres(t *testing.T) {
	ctx, pool, repository := newOAuthSigninFactorStore(t)
	if _, err := pool.Raw().Exec(ctx, totpFactorSQL); err != nil {
		t.Fatal("install native TOTP schema", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	seedContext, stopSeed := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(stopSeed)
	seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "device-owner", now)
	var factorID string
	if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='device-owner'`).Scan(&factorID); err != nil {
		t.Fatal("read original active factor", err)
	}
	for _, mode := range []string{"exact", "sibling-purpose", "suffixed-purpose", "sibling-schema", "schema-version", "contributor-version", "foreign-invocation", "foreign-actor", "stale-authority", "stale-enrollment", "OTP-sibling"} {
		t.Run(mode, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=1 WHERE user_id='device-owner'; UPDATE identity_mfa.totp_factors SET enrollment_version=1 WHERE user_id='device-owner'`); err != nil {
				t.Fatal("restore factor fixture", err)
			}
			operation := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-revoke", SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectUser}
			probe := &trustedDeviceRevokeFactorProbe{factorID: factorID, descriptor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}
			actor := "device-owner"
			switch mode {
			case "sibling-purpose":
				operation.OperationID = "identity.mfa.trusted-device-use"
			case "suffixed-purpose":
				operation.OperationID += ".extra"
			case "sibling-schema":
				operation.SchemaID = "mfa-disable"
			case "schema-version":
				operation.SchemaVersion = 2
			case "contributor-version":
				probe.descriptor.Version = 2
			case "foreign-invocation":
				probe.foreign = true
			case "foreign-actor":
				actor = "other-user"
			case "stale-authority":
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=2 WHERE user_id='device-owner'`); err != nil {
					t.Fatal(err)
				}
			case "stale-enrollment":
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.totp_factors SET enrollment_version=2 WHERE user_id='device-owner'`); err != nil {
					t.Fatal(err)
				}
			case "OTP-sibling":
				probe.checkOTP = true
			}
			probe.operation = operation
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "device-owner", ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, PolicyID: "device-revoke", PolicyVersion: 1, CorrelationID: string(id)}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation})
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
				Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: actor}, Subject: audit.SubjectInput{Type: "user", ID: string(binding.UserID)},
				Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
				Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "user", "aggregate.id": string(binding.UserID), "aggregate.before_version": "0", "aggregate.after_version": "0", "retention.class": "protected"}})
			if err != nil {
				t.Fatal(err)
			}
			digest, err := kernel.FeatureAuditBindingDigest(binding, operation, "user", seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "user", Feature: &kernel.FeatureRegistration{Contributor: probe.Descriptor(), Operation: operation}, Lifecycle: &kernel.LifecyclePlan{EventType: "mfa.trusted-device-revoked.v1"},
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
				t.Fatal("fixture did not enter the registered factor consumer", applyErr)
			}
			if mode == "exact" || mode == "OTP-sibling" {
				if probe.guardErr != nil {
					t.Fatal("exact native device revocation rejected original TOTP factor", probe.guardErr)
				}
				if mode == "OTP-sibling" {
					var invalid identity.InvalidInputError
					if !errors.As(probe.otpErr, &invalid) {
						t.Fatal("device revocation widened the OTP session factor consumer", probe.otpErr)
					}
				}
			} else {
				var invalid identity.InvalidInputError
				if !errors.As(probe.guardErr, &invalid) && !errors.Is(probe.guardErr, identity.ForbiddenError{}) {
					t.Fatal("foreign or stale invocation was not denied", probe.guardErr)
				}
			}
			if err := RequireTOTPSessionFactor(ctx, probe.retained, probe, binding.UserID, factorID, TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1}); err == nil {
				t.Fatal("closed Work retained factor authority")
			}
			var effects int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM oauth_signin_factor_probe WHERE command_id=$1`, string(id)).Scan(&effects); err != nil || effects != 0 {
				t.Fatal("factor-only Work retained a provisional effect", effects, err)
			}
		})
	}
}

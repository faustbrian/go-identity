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

// oauthDeviceFactorProbe is the issuer's device Work reduced to the factor
// fence: the human comes from the frozen source record, not the binding.
type oauthDeviceFactorProbe struct {
	operation       identity.FeatureOperation
	descriptor      kernel.ContributorDescriptor
	record          session.Session
	pool            *database.Pool
	entered, locked bool
	guardErr        error
}

func (p *oauthDeviceFactorProbe) Descriptor() kernel.ContributorDescriptor { return p.descriptor }
func (p *oauthDeviceFactorProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation}
}
func (*oauthDeviceFactorProbe) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return nil
}
func (*oauthDeviceFactorProbe) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}
func (*oauthDeviceFactorProbe) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.ForbiddenError{}
}

func (p *oauthDeviceFactorProbe) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.entered = true
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO oauth_signin_factor_probe VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.guardErr = RequireOAuthDeviceSessionFactors(ctx, w, p, p.record)
	if p.guardErr != nil {
		return identity.FeatureReceipt{}, p.guardErr
	}
	source, _ := p.record.Bindings()
	factor, _ := p.record.MFAAuthentication().Bindings()
	other, err := p.pool.Raw().Begin(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer other.Rollback(ctx)
	_, err = other.Exec(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 FOR UPDATE NOWAIT`, string(spec.Binding.TenantID), string(source.UserID), factor.FactorID)
	var locked *pgconn.PgError
	p.locked = errors.As(err, &locked) && locked.Code == "55P03"
	return identity.FeatureReceipt{}, identity.UnavailableError{}
}

// The device fence runs inside native coordinator Work for issuance,
// approval and the issuing poll, locks the source session's original factor,
// and refuses a stale or recovery-code source and a binding that names the
// wrong actor, user or flow.
func TestOAuthDeviceSessionFactorUsesExactNativeWorkPostgres(t *testing.T) {
	ctx, pool, repository := newOAuthSigninFactorStore(t)
	if _, err := pool.Raw().Exec(ctx, totpFactorSQL); err != nil {
		t.Fatal("install native factor history", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	seedContext, stopSeed := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(stopSeed)
	seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "issuer-owner", now)
	var factorID string
	if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='issuer-owner'`).Scan(&factorID); err != nil {
		t.Fatal(err)
	}
	admitted := map[string]bool{"authorize": true, "token": true}
	// Approval's Work needs the kernel's full consent profile (counters and
	// consent recording), which only the issuer composes; its fence is proven
	// through the issuer in the Reference device rows, and its binding rule by
	// TestOAuthDeviceSessionBindingTiesTheCommandToItsSource.
	for _, mode := range []string{"authorize", "token", "token-recovery-code", "authorize-recovery-code", "token-stale-enrollment", "authorize-stale-authority", "token-empty-poll"} {
		t.Run(mode, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=9 WHERE user_id='issuer-owner'; UPDATE identity_mfa.totp_factors SET enrollment_version=7 WHERE user_id='issuer-owner'`); err != nil {
				t.Fatal(err)
			}
			operation, event, before := "identity.oauth-server.device-token", "grant.code_exchanged.v1", uint64(4)
			switch {
			case mode == "authorize" || mode == "authorize-recovery-code" || mode == "authorize-stale-authority":
				operation, event, before = "identity.oauth-server.device-authorize", "oauth_device.created.v1", 0
			case mode == "token-empty-poll":
				event = "oauth_device.polled.v1"
			}
			binding, feature, life := oauthDeviceFactorScope(operation, event, before)
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding.CommandID, binding.CorrelationID = id, string(id)
			method := "totp"
			if mode == "token-recovery-code" || mode == "authorize-recovery-code" {
				method = "recovery-code"
			}
			record := passwordMFALocaleFactorSession(t, method, factorID, 7, 9)
			s, _ := record.Bindings()
			s.UserID, s.Authentication.Proof.Subject = "issuer-owner", "issuer-owner"
			vector, _ := s.Authority.Bindings()
			vector.Factor.Binding.ScopeKey, err = FactorAuthorityKey(s.TenantID, s.UserID)
			if err != nil {
				t.Fatal(err)
			}
			s.Authority, _ = session.NewAuthoritySnapshot(vector)
			record, err = session.NewSessionWithPasswordMFA(s, record.MFAAuthentication())
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "token-stale-enrollment":
				_, err = pool.Raw().Exec(ctx, `UPDATE identity_mfa.totp_factors SET enrollment_version=8 WHERE user_id='issuer-owner'`)
			case "authorize-stale-authority":
				_, err = pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=10 WHERE user_id='issuer-owner'`)
			}
			if err != nil {
				t.Fatal(err)
			}
			probe := &oauthDeviceFactorProbe{record: record, pool: pool, operation: feature.Operation, descriptor: feature.Contributor}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: feature.Operation})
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
			// The issuer's subject types: a device record, except where the
			// lifecycle advances the grant (the issuing poll).
			subject := "oauth_device"
			if event == "grant.code_exchanged.v1" {
				subject = "oauth_grant"
			}
			actor := audit.ActorInput{Kind: audit.ActorService, ID: string(binding.ActorID)}
			seed, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: feature.Operation.OperationID, Outcome: audit.OutcomeSucceeded,
				Actor: actor, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
				Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
				Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": subject, "aggregate.id": binding.RecordID, "aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
			if err != nil {
				t.Fatal(err)
			}
			digest, err := kernel.FeatureAuditBindingDigest(binding, feature.Operation, subject, seed)
			if err != nil {
				t.Fatal(err)
			}
			declared := kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: subject, Feature: &feature, Lifecycle: &life,
				Audits: []kernel.AuditPlan{{EventType: feature.Operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}
			plan, err := coordinator.PrepareCommandPlan(binding, command, declared)
			if err != nil {
				t.Fatal("prepare registered device Work", err)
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
				t.Fatal("factor-only Work unexpectedly committed")
			}
			if !probe.entered {
				t.Fatal("did not enter registered device consumer", applyErr)
			}
			if admitted[mode] {
				if probe.guardErr != nil || !probe.locked {
					t.Fatal("source factor was not admitted and locked", probe.guardErr, probe.locked)
				}
			} else if probe.guardErr == nil {
				t.Fatal("non-granting, stale or foreign device Work acquired factor authority")
			}
		})
	}
}

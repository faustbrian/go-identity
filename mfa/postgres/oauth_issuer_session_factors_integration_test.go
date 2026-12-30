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

// Only the consumer invocation is controlled. The coordinator and original
// factor/account tables are native; this fixture does not authenticate a user
// or implement a locale mutation.
type oauthIssuerFactorProbe struct {
	operation            identity.FeatureOperation
	descriptor           kernel.ContributorDescriptor
	record               session.Session
	pool                 *database.Pool
	foreign              bool
	entered, locked      bool
	guardErr, genericErr error
	retained             kernel.Work
}

func (p *oauthIssuerFactorProbe) Descriptor() kernel.ContributorDescriptor { return p.descriptor }
func (p *oauthIssuerFactorProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation}
}
func (*oauthIssuerFactorProbe) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return nil
}
func (*oauthIssuerFactorProbe) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}
func (*oauthIssuerFactorProbe) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.ForbiddenError{}
}

func (p *oauthIssuerFactorProbe) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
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
	p.guardErr = RequireOAuthIssuerSessionFactors(ctx, w, owner, p.record)
	if p.guardErr != nil {
		return identity.FeatureReceipt{}, p.guardErr
	}
	factor, _ := p.record.MFAAuthentication().Bindings()
	p.genericErr = RequireTOTPSessionFactor(ctx, w, owner, spec.Binding.UserID, factor.FactorID, TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion})
	other, err := p.pool.Raw().Begin(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer other.Rollback(ctx)
	_, err = other.Exec(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 FOR UPDATE NOWAIT`, string(spec.Binding.TenantID), string(spec.Binding.UserID), factor.FactorID)
	var locked *pgconn.PgError
	p.locked = errors.As(err, &locked) && locked.Code == "55P03"
	// This factor-only invocation owns no issuer effect, even when admitted.
	return identity.FeatureReceipt{}, identity.UnavailableError{}
}

func TestOAuthIssuerSessionFactorUsesExactNativeWorkPostgres(t *testing.T) {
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
	for _, mode := range []string{"exact", "code-exchange", "refresh-rotation", "human-exchange", "human-exchange-recovery-code", "foreign-invocation", "foreign-actor", "revocation", "other-schema", "other-contributor", "event-index", "stale-authority", "stale-enrollment", "missing-original-factor", "password-recovery-code"} {
		t.Run(mode, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=9 WHERE user_id='issuer-owner'; UPDATE identity_mfa.totp_factors SET enrollment_version=7 WHERE user_id='issuer-owner'`); err != nil {
				t.Fatal(err)
			}
			binding, feature, life := oauthIssuerFactorScope("identity.oauth-server.authorize", "grant.created.v1")
			binding.UserID, binding.ActorID = "issuer-owner", "issuer-owner"
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding.CommandID, binding.CorrelationID = id, string(id)
			record := passwordMFALocaleFactorSession(t, "totp", factorID, 7, 9)
			if mode == "password-recovery-code" || mode == "human-exchange-recovery-code" {
				record = passwordMFALocaleFactorSession(t, "recovery-code", factorID, 7, 9)
			}
			s, _ := record.Bindings()
			s.UserID, s.Authentication.Proof.Subject = binding.UserID, string(binding.UserID)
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
			probe := &oauthIssuerFactorProbe{record: record, pool: pool}
			switch mode {
			case "code-exchange":
				binding, feature, life = oauthIssuerFactorScope("identity.oauth-server.token", "grant.code_exchanged.v1")
			case "refresh-rotation":
				binding, feature, life = oauthIssuerFactorScope("identity.oauth-server.token", "grant.refresh_rotated.v1")
			case "human-exchange", "human-exchange-recovery-code":
				binding, feature, life = oauthIssuerFactorScope("identity.oauth-server.token", "oauth_access.exchanged.v1")
				life.BeforeVersion, life.AfterVersion = 0, 1
			case "foreign-invocation":
				probe.foreign = true
			case "foreign-actor":
				binding.ActorID = "other-user"
			case "revocation":
				life.EventType = "grant.revoked.v1"
			case "other-schema":
				feature.Operation.SchemaID = "identity.oauth-server.authorize.configured-workload-v1"
				binding.SchemaID = feature.Operation.SchemaID
			case "other-contributor":
				feature.Contributor.ContractID = "identity.session.store"
			case "event-index":
				life.EventIndex = 1
			case "stale-authority":
				_, err = pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=10 WHERE user_id='issuer-owner'`)
			case "stale-enrollment":
				_, err = pool.Raw().Exec(ctx, `UPDATE identity_mfa.totp_factors SET enrollment_version=8 WHERE user_id='issuer-owner'`)
			case "missing-original-factor":
				metadata, _ := record.MFAAuthentication().Bindings()
				metadata.FactorID = "BwcHBwcHBwcHBwcHBwcHBw"
				factor, factorErr := session.NewMFAAuthentication(metadata)
				if factorErr != nil {
					t.Fatal(factorErr)
				}
				probe.record, err = session.NewSessionWithPasswordMFA(s, factor)
			}
			if err != nil {
				t.Fatal(err)
			}
			binding.UserID, binding.CommandID, binding.CorrelationID = "issuer-owner", id, string(id)
			if mode != "foreign-actor" {
				binding.ActorID = "issuer-owner"
			}
			probe.operation, probe.descriptor = feature.Operation, feature.Contributor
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
			seed, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: feature.Operation.OperationID, Outcome: audit.OutcomeSucceeded,
				Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "user", ID: binding.RecordID},
				Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
				Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "user", "aggregate.id": binding.RecordID, "aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
			if err != nil {
				t.Fatal(err)
			}
			digest, err := kernel.FeatureAuditBindingDigest(binding, feature.Operation, "user", seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "user", Feature: &feature, Lifecycle: &life,
				Audits: []kernel.AuditPlan{{EventType: feature.Operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
			if err != nil {
				t.Fatal("prepare registered issuer Work", err)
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
				t.Fatal("did not enter registered issuer consumer", applyErr)
			}
			if mode == "exact" || mode == "code-exchange" || mode == "refresh-rotation" || mode == "human-exchange" {
				if probe.guardErr != nil || !probe.locked {
					t.Fatal("original factor was not admitted and locked", probe.guardErr, probe.locked)
				}
				var invalid identity.InvalidInputError
				if !errors.As(probe.genericErr, &invalid) {
					t.Fatal("general TOTP action allowlist widened")
				}
			} else if probe.guardErr == nil {
				t.Fatal("foreign or stale authority admitted")
			}
			if err := RequireOAuthIssuerSessionFactors(ctx, probe.retained, probe, probe.record); err == nil {
				t.Fatal("closed Work retained factor authority")
			}
			var effects int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM oauth_signin_factor_probe WHERE command_id=$1`, string(id)).Scan(&effects); err != nil || effects != 0 {
				t.Fatal("aborted Work retained provisional effect", effects, err)
			}
			var row string
			var last *string
			if err := pool.Raw().QueryRow(ctx, `SELECT row_version::text,last_step::text FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='issuer-owner'`).Scan(&row, &last); err != nil || row != "1" || last != nil {
				t.Fatal("issuer guard changed factor/replay state", err)
			}
		})
	}
}

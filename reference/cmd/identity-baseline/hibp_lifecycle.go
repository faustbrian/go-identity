package main

import (
	"context"
	"errors"
	"time"

	audit "github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/stdlib"
)

// The selected profile's provider configurations. Next is the reviewed
// successor a native configuration change moves to; it changes the candidate
// bound, so it is a real settings change and not a relabel.
const (
	baselineHIBPCurrent    = "local-baseline-hibp-v1"
	baselineHIBPNext       = "local-baseline-hibp-v2"
	baselineHIBPPolicyID   = "AAAAAAAAAAAAAAAAAAAACg"
	baselineHIBPSchema     = "hibp_lifecycle"
	baselineHIBPNamespace  = "hibp-lifecycle"
	baselineHIBPRiskPolicy = "hibp-risk-policy"
)

// The default (non-lifecycle) screening profile. Signup screening's security
// audit is attributed to its own opaque audit policy ID, as the security event
// profile requires, at the signup HTTP policy revision; the native signup
// configuration keeps its own policy name.
const (
	baselineHIBPScreeningProfile = "local-baseline-v1"
	baselineSignupPolicy         = "password-signup"
	baselineSignupScreeningAudit = "AAAAAAAAAAAAAAAAAAAACw"
	baselineSignupPolicyRevision = 9
)

// baselineHIBPScreening is the Reference observed composition the default
// graph uses: the same padded provider, fail-closed audit delivery through the
// graph's audit custody and bounds as the lifecycle profile, under the
// default screening profile.
func baselineHIBPScreening(o options, sink audit.Sink) reference.HIBPConfiguration {
	return reference.HIBPConfiguration{ModuleVersion: "v0.0.0-local-baseline", SecurityContactURL: o.origin + "/security", PolicyVersion: baselineHIBPScreeningProfile, MaxWaiters: 8, MaxCandidateBytes: 128, CacheBytes: 8 << 20,
		Observation: hibp.ObservationConfig{Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second}}
}

var baselineHIBPVersions = reference.ManagedHIBPLifecycleVersions{Cache: 1, Provisioning: 2, Configuration: 3, Enrollment: 7, Policy: 8, PolicyProvisioning: 9}

// baselineScreeningPolicy is a password flow's screening policy. Under
// -hibp-lifecycle the Reference provider Clients keep evidence for 24 hours,
// so the flows that consume that evidence use the same HIBP cache lifetime.
func baselineScreeningPolicy(o options, reset, change bool) (risk.Policy, error) {
	// The Reference screening composition fixes a 24-hour provider cache,
	// which the observed provider requires the policy to match.
	c := baselineRiskPolicyConfig(3, true, reset, change)
	c.HIBP.CacheTTL = 24 * time.Hour
	return risk.NewPolicy(c)
}

// baselineHIBPNativePolicy is the native risk policy for the selected flows. Its
// HIBP cache lifetime matches the Reference provider Clients (24 hours), which
// the observed provider requires; the profiles are the baseline's own.
func baselineHIBPNativePolicy(o options) (risk.Policy, error) {
	c := baselineRiskPolicyConfig(3, true, o.passwordReset, o.passwordChange)
	c.HIBP.CacheTTL = 24 * time.Hour
	return risk.NewPolicy(c)
}

func baselineHIBPLifecycle(o options, evidence risk.EvidenceKey, coordinator kernel.CoordinatorConfig, sink audit.Sink) (reference.ManagedHIBPLifecycle, error) {
	current, err := baselineHIBPNativePolicy(o)
	if err != nil {
		return reference.ManagedHIBPLifecycle{}, err
	}
	next, err := current.TightenAuthenticationLimit(9)
	if err != nil {
		return reference.ManagedHIBPLifecycle{}, err
	}
	provider := reference.HIBPConfiguration{ModuleVersion: "v0.0.0-local-baseline", SecurityContactURL: o.origin + "/security", PolicyVersion: baselineHIBPCurrent, MaxWaiters: 8, MaxCandidateBytes: 128, CacheBytes: 8 << 20,
		Observation: hibp.ObservationConfig{Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second}}
	successor := provider
	successor.PolicyVersion, successor.MaxCandidateBytes = baselineHIBPNext, 256
	return reference.ManagedHIBPLifecycle{
		Profile: riskpg.HIBPCacheResetAuthorityConfig{Schema: baselineHIBPSchema, ConfigurationVersion: baselineHIBPCurrent, PolicyID: baselineHIBPPolicyID, AuthorityNamespace: baselineHIBPNamespace, ProfileID: baselineHIBPProfile, TenantID: baselineTenant, PolicyVersion: 9, MaximumDuration: time.Second},
		Current: provider, Next: successor, ConfigurationGeneration: 1,
		Policy:            riskpg.RiskPolicyChangeConfig{Schema: baselineHIBPSchema, TenantID: baselineTenant, RiskPolicyID: baselineHIBPPolicy, PolicyID: baselineHIBPPolicyID, PolicyVersion: 9, AuthorityNamespace: baselineHIBPRiskPolicy, MaximumDuration: coordinator.MaximumDuration, Current: current, Next: next, Generation: 1, DigestKeyReference: "local-baseline-v1", DigestKeyGeneration: 1, EvidenceKeys: []risk.EvidenceKey{evidence}},
		GlobalAuthorityID: "deployment",
		Caller:            authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: baselineHIBPService}, Tenant: baselineTenant}},
		Coordinator:       coordinator, RetentionPolicyVersion: 1,
	}, nil
}

// baselineHIBPRequest is the screening request for one password command. The
// lifecycle fills the current provider configuration and risk-policy versions.
func baselineHIBPRequest(operation, purpose, scope string, action risk.Action, tenant identity.TenantID, command, correlation identity.CommandID, actor audit.ActorInput, attempt identity.PreAuthTransactionID, policyID string, candidate primitive.Secret) hibp.CheckRequest {
	return hibp.CheckRequest{OperationID: operation, Action: action, TenantID: tenant, ReplayID: command, Purpose: purpose, SubjectScope: scope, Candidate: candidate,
		Attribution: &hibp.SecurityAttribution{CommandID: command, CorrelationID: correlation, Actor: actor, AttemptID: attempt, PolicyID: policyID}}
}

// migrateBaselineHIBPLifecycle installs the managed HIBP history with the
// native runner after the Reference migrations, then bootstraps both service
// epochs at one. A rerun finds an empty plan and existing epochs unchanged.
func migrateBaselineHIBPLifecycle(ctx context.Context, pool *database.Pool, controls *reference.ManagedHIBPLifecycleControls, lifecycle reference.ManagedHIBPLifecycle) error {
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		return err
	}
	// HIBP commands publish canonical lifecycle events. The canonical outbox
	// steps extend the existing identity_outbox ledger natively, keeping its
	// Reference-installed version 1, as the Reference documents for native
	// lifecycle owners; then the managed HIBP history gets its own ledger.
	for _, owner := range []struct {
		namespace string
		source    migrations.Source
	}{
		{"identity_outbox", identityoutbox.CanonicalLifecycleMigrationSource{}},
		{reference.ManagedHIBPLifecycleMigrationNamespace, controls.MigrationSource(lifecycle, baselineHIBPVersions)},
	} {
		native, err := backend.ForNamespace(owner.namespace)
		if err != nil {
			return err
		}
		runner, err := migrations.NewRunner(owner.source, native)
		if err != nil {
			return err
		}
		if _, err := runner.Up(ctx); err != nil {
			return err
		}
		plan, err := runner.Plan(ctx)
		if err != nil {
			return err
		}
		if len(plan.Steps()) != 0 {
			return errLocalProfile
		}
	}
	for _, namespace := range []string{baselineHIBPNamespace, baselineHIBPRiskPolicy} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			return err
		}
		_, err = authority.InitializeAuthority(ctx, tx, authority.AuthorityScope{TenantID: baselineTenant, PolicyNamespace: namespace, SubjectID: baselineHIBPService}, time.Second)
		if errors.Is(err, authority.ErrAuthorityConflict) {
			_ = tx.Rollback(ctx)
			continue
		}
		if err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

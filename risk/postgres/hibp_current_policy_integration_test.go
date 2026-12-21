//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	password "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

func hibpCurrentPolicyExecutor(t *testing.T, ctx context.Context, pool *database.Pool, reset HIBPCacheResetExecutorConfig) (*RiskPolicyChangeExecutor, RiskPolicyChangeExecutorConfig) {
	t.Helper()
	cfg := hibpCurrentRiskConfig(t)
	cfg.PolicyID, cfg.PolicyVersion = reset.Authority.config.PolicyID, reset.Authority.config.PolicyVersion
	installRiskPolicySources(t, ctx, pool, RiskPolicyMigrationSource{Schema: cfg.Schema, Version: 90}, RiskPolicyProvisioningSource{Config: cfg, Version: 91})
	a, err := NewRiskPolicyChangeAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	caller := reset.Caller.Clone()
	caller.Request.Action = authorization.Action(identity.RiskPolicyChangeOperation().OperationID)
	caller.Request.Resource = authorization.Resource{Type: kernel.RiskPolicyResource, ID: authorization.ResourceID(cfg.RiskPolicyID)}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = authority.InitializeAuthority(ctx, tx, authority.AuthorityScope{TenantID: caller.Request.Tenant, PolicyNamespace: cfg.AuthorityNamespace, SubjectID: caller.Request.Subject.ID}, time.Second); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	cc := reset.Coordinator
	cc.QueryPolicy = &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: cfg.PolicyVersion, Authorization: siteFixturePolicy{caller: caller}}
	cc.AdmissionPolicy = cc.QueryPolicy
	c := RiskPolicyChangeExecutorConfig{Pool: pool, Authority: a, Audit: reset.Audit, Lifecycle: reset.Lifecycle, Coordinator: cc, Caller: caller, RetentionPolicyVersion: reset.RetentionPolicyVersion}
	exec, err := NewRiskPolicyChangeExecutor(c)
	if err != nil {
		t.Fatal(err)
	}
	return exec, c
}

func hibpCurrentRequest(t *testing.T, tenant identity.TenantID, coreVersion uint64, candidateText string) hibp.CheckRequest {
	t.Helper()
	candidate, err := password.NewSecret([]byte(candidateText))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(candidate.Destroy)
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return hibp.CheckRequest{OperationID: "identity.password.signup", TenantID: tenant, Action: "identity.password.signup", Purpose: "password-create", SubjectScope: "synthetic-subject", PolicyVersion: "configured-v1", ReplayID: id, Candidate: candidate, Attribution: &hibp.SecurityAttribution{CommandID: id, CorrelationID: id, Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, AttemptID: identity.PreAuthTransactionID(id), PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", PolicyVersion: coreVersion}}
}

func hibpCurrentAssessment(t *testing.T, ctx context.Context, provider *HIBPCurrentPolicyProvider, request hibp.CheckRequest, signal risk.Signal, version uint64) {
	t.Helper()
	now := time.Now().UTC()
	scope := risk.Context{Tenant: string(request.TenantID), Operation: request.Action, Attempt: string(request.ReplayID), Now: now}
	signals := []risk.Signal{signal}
	for _, name := range []string{"status", "velocity"} {
		signals = append(signals, risk.Signal{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Name: name, State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: now, ExpiresAt: now.Add(time.Minute)})
	}
	assessment, err := provider.AssessCurrent(ctx, scope, signals)
	if err != nil || assessment.Decision.Action != risk.Allow || assessment.PolicyVersion != version {
		t.Fatal("actual current primary policy did not consume unchanged HIBP facts", err)
	}
	if signals[0] != signal || scope.Now != now {
		t.Fatal("assessment rewrote original signal/scope instants")
	}
}

func TestHIBPCurrentPolicyNativePostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool, reset, resetConfig := hibpNativeProductionFixture(t, ctx, false)
	c, transport := hibpCurrentPolicyConfig(t)
	hibpConfig := c.Configuration.authority.config
	installHIBPConfiguration(t, ctx, pool, hibpConfig, 1)
	c.Configuration = hibpConfigurationExecutor(t, pool, resetConfig, hibpConfig, false)
	var policyConfig RiskPolicyChangeExecutorConfig
	c.Policy, policyConfig = hibpCurrentPolicyExecutor(t, ctx, pool, resetConfig)
	sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	c.Observation.Delivery = audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}
	provider, err := NewHIBPCurrentPolicyProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	tenant := policyConfig.Authority.config.TenantID

	resetID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	originalReset, err := reset.Prepare(ctx, resetID, 1)
	if err != nil {
		t.Fatal(err)
	}
	resetResult, err := reset.Execute(ctx, originalReset)
	if err != nil || resetResult.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original native reset did not commit", err)
	}
	resetWire, err := json.Marshal(resetResult)
	if err != nil {
		t.Fatal(err)
	}

	request := hibpCurrentRequest(t, tenant, 3, "synthetic-hibp-current-cached")
	first, err := provider.Assess(ctx, request)
	if err != nil || first.State != risk.SignalClean || transport.calls.Load() != 1 {
		t.Fatal("genuine native current predecessor denied", err)
	}
	hibpCurrentAssessment(t, ctx, provider, request, first, 3)
	beforePolicy, err := c.Policy.CurrentPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}

	foreign := request
	foreign.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
	if signal, err := provider.Assess(ctx, foreign); err == nil || signal.State != 0 {
		t.Fatal("foreign tenant obtained current provider evidence")
	}
	if transport.calls.Load() != 1 {
		t.Fatal("foreign tenant reached borrowed provider")
	}

	deniedConfig := policyConfig
	deniedConfig.Coordinator.QueryPolicy = &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: policyConfig.Authority.config.PolicyVersion, Authorization: siteFixturePolicy{caller: policyConfig.Caller, deny: true}}
	deniedConfig.Coordinator.AdmissionPolicy = deniedConfig.Coordinator.QueryPolicy
	denied, err := NewRiskPolicyChangeExecutor(deniedConfig)
	if err != nil {
		t.Fatal(err)
	}
	deniedProviderConfig := c
	deniedProviderConfig.Policy = denied
	deniedProvider, err := NewHIBPCurrentPolicyProvider(deniedProviderConfig)
	if err != nil {
		t.Fatal(err)
	}
	if signal, err := deniedProvider.Assess(ctx, request); err == nil || signal.State != 0 {
		t.Fatal("denied current service obtained provider evidence")
	}
	if transport.calls.Load() != 1 {
		t.Fatal("denied service reached provider")
	}

	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	change, err := c.Policy.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	transport.setHook(func() error {
		result, err := c.Policy.Execute(ctx, change)
		if err != nil {
			return err
		}
		if result.Outcome != identity.CommitOutcomeCommitted {
			return errors.New("synthetic policy change not committed")
		}
		return nil
	})
	crossing := hibpCurrentRequest(t, tenant, 3, "synthetic-hibp-crossing-policy")
	if signal, err := provider.Assess(ctx, crossing); err == nil || signal.State != 0 {
		t.Fatal("policy transition during actual provider IO returned usable evidence")
	}
	transport.setHook(nil)
	afterPolicy, err := c.Policy.CurrentPolicy(ctx)
	if err != nil || afterPolicy.Generation() != beforePolicy.Generation()+1 || afterPolicy.Binding() != policyConfig.Authority.config.Next.Binding() || afterPolicy.DigestKeyReference() != beforePolicy.DigestKeyReference() || afterPolicy.DigestKeyGeneration() != beforePolicy.DigestKeyGeneration() {
		t.Fatal("actual native current successor/key continuity lost", err)
	}
	if signal, err := provider.Assess(ctx, request); err == nil || signal.State != 0 {
		t.Fatal("old numeric risk-policy attribution remained usable")
	}
	request.Attribution.PolicyVersion = 4
	second, err := provider.Assess(ctx, request)
	if err != nil || second.State != risk.SignalClean || second.ObservedAt != first.ObservedAt || second.ProviderValidUntil != first.ProviderValidUntil || second.ExpiresAt.After(first.ProviderValidUntil) || transport.calls.Load() != 2 {
		t.Fatal("successor lost original provider age or created a shadow cache", err)
	}
	hibpCurrentAssessment(t, ctx, provider, request, second, 4)

	transport.setHook(func() error {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err = authority.AdvanceAuthority(ctx, tx, c.Policy.actorScope(), afterPolicy.AuthorityVersion(), time.Second); err != nil {
			return err
		}
		return tx.Commit(ctx)
	})
	epochCrossing := hibpCurrentRequest(t, tenant, 4, "synthetic-hibp-crossing-epoch")
	if signal, err := provider.Assess(ctx, epochCrossing); err == nil || signal.State != 0 {
		t.Fatal("service epoch transition during IO returned usable evidence")
	}
	transport.setHook(nil)

	recovered, err := reset.Recover(ctx, resetID)
	if err != nil {
		t.Fatal(err)
	}
	recoveredWire, err := json.Marshal(recovered)
	if err != nil || string(recoveredWire) != string(resetWire) {
		t.Fatal("risk transition renewed original native reset receipt", err)
	}

	configurationID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	configurationChange, err := c.Configuration.Prepare(ctx, configurationID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := c.Configuration.Execute(ctx, configurationChange); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual native configuration successor did not commit", err)
	}
	if signal, err := provider.Assess(ctx, request); err == nil || signal.State != 0 {
		t.Fatal("retired immutable Client returned provider evidence")
	}
	if transport.calls.Load() != 3 {
		t.Fatal("retired Client or denied callers reached provider")
	}
	t.Log(fmt.Sprintf("native risk generation=%d core=%d unchanged digest generation=%d; original HIBP observation/validity and reset receipt retained; config successor denied immutable Client; synthetic provider calls=%d", afterPolicy.Generation(), afterPolicy.Binding().Version(), afterPolicy.DigestKeyGeneration(), transport.calls.Load()))
}

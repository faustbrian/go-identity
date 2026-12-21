//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	reference "github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	password "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func hibpCurrentPolicyControl(t *testing.T, ctx context.Context, pool *database.Pool, service authority.AuthorityScope) *riskpg.RiskPolicyChangeExecutor {
	t.Helper()
	current := configuredHIBPPolicy(t, 24*time.Hour)
	next, err := current.TightenAuthenticationLimit(9)
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := riskpg.RiskPolicyChangeConfig{Schema: "hibp_cache", TenantID: identity.TenantID(service.TenantID), RiskPolicyID: "BAQEBAQEBAQEBAQEBAQEBA", PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", PolicyVersion: 3, AuthorityNamespace: "hibp-current-risk-policy", MaximumDuration: 2 * time.Second, Current: current, Next: next, Generation: 1, DigestKeyReference: "existing-linkage-v1", DigestKeyGeneration: 1, EvidenceKeys: []risk.EvidenceKey{key}}
	for _, source := range []migrations.Source{riskpg.RiskPolicyMigrationSource{Schema: cfg.Schema, Version: 90}, riskpg.RiskPolicyProvisioningSource{Config: cfg, Version: 91}} {
		list, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range list {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, migration.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("existing native risk policy installation", err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, err := riskpg.NewRiskPolicyChangeAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: service.SubjectID}, Tenant: service.TenantID, Action: authorization.Action(identity.RiskPolicyChangeOperation().OperationID), Resource: authorization.Resource{Type: kernel.RiskPolicyResource, ID: authorization.ResourceID(cfg.RiskPolicyID)}}}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = authority.InitializeAuthority(ctx, tx, authority.AuthorityScope{TenantID: service.TenantID, SubjectID: service.SubjectID, PolicyNamespace: cfg.AuthorityNamespace}, time.Second); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: hibpCacheControlPolicy{caller}}
	exec, err := riskpg.NewRiskPolicyChangeExecutor(riskpg.RiskPolicyChangeExecutorConfig{Pool: pool, Authority: a, Audit: audits, Lifecycle: writer, Caller: caller, RetentionPolicyVersion: 1, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: policy, AdmissionPolicy: policy}})
	if err != nil {
		t.Fatal(err)
	}
	return exec
}

func TestHIBPCurrentPolicyReferencePostgresTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	reset, pool, service := hibpCacheControlFixture(t, ctx)
	var calls atomic.Int32
	var crossing atomic.Bool
	started, release := make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	t.Cleanup(finish)
	transport, _, _, cfg := configuredHIBPFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if crossing.CompareAndSwap(true, false) {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			case <-ctx.Done():
				return
			}
		}
		fmt.Fprint(w, "00000000000000000000000000000000000:0\r\n")
	})
	sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Observation.Delivery = audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}
	old, err := reference.NewHIBPCacheScreening(ctx, cfg, transport, clock.System{}, configuredHIBPPolicy(t, 24*time.Hour), reset)
	if err != nil {
		t.Fatal(err)
	}
	nextCfg := cfg
	nextCfg.PolicyVersion = "configured-v2"
	nextCfg.MaxCandidateBytes = 64
	nextReset := hibpConfigurationReset(t, pool, service, nextCfg.PolicyVersion)
	next, err := reference.NewHIBPCacheScreening(ctx, nextCfg, transport, clock.System{}, configuredHIBPPolicy(t, 24*time.Hour), nextReset)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		if err := old.Close(cleanup); err != nil {
			t.Error(err)
		}
		if err := next.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	configuration := hibpConfigurationControl(t, ctx, pool, service, old.ConfigurationBinding(), next.ConfigurationBinding())
	policy := hibpCurrentPolicyControl(t, ctx, pool, service)
	owner, err := reference.NewHIBPCurrentPolicyScreening(old, next, configuration, policy)
	if err != nil {
		t.Fatal(err)
	}
	if wrong, err := reference.NewHIBPCurrentPolicyScreening(next, old, configuration, policy); err == nil || wrong != nil {
		t.Fatal("swapped concrete pair admitted")
	}
	request := func(version string, core uint64, text string) hibp.CheckRequest {
		r := configuredHIBPRequest(t)
		r.TenantID = identity.TenantID(service.TenantID)
		r.PolicyVersion = version
		r.Attribution.PolicyVersion = core
		candidate, err := password.NewSecret([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(candidate.Destroy)
		r.Candidate = candidate
		return r
	}
	assess := func(r hibp.CheckRequest, signal risk.Signal, version uint64) {
		now := time.Now().UTC()
		scope := risk.Context{Tenant: string(r.TenantID), Operation: r.Action, Attempt: string(r.ReplayID), Now: now}
		status := risk.Signal{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}
		assessment, err := owner.AssessCurrent(ctx, scope, []risk.Signal{status, signal})
		if err != nil || assessment.Decision.Action != risk.Allow || assessment.PolicyVersion != version {
			t.Fatal("Reference did not consume actual native current policy", err)
		}
	}
	before, err := policy.CurrentPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	firstRequest := request(cfg.PolicyVersion, 3, configuredHIBPCandidate)
	first, err := owner.Assess(ctx, firstRequest)
	if err != nil || first.State != risk.SignalClean || calls.Load() != 1 {
		t.Fatal("current native Reference screening failed", err)
	}
	assess(firstRequest, first, 3)
	foreign := firstRequest
	foreign.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
	if signal, err := owner.Assess(ctx, foreign); err == nil || signal.State != 0 {
		t.Fatal("foreign tenant screened")
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	change, err := policy.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	crossing.Store(true)
	type result struct {
		signal risk.Signal
		err    error
	}
	done := make(chan result, 1)
	crossingRequest := request(cfg.PolicyVersion, 3, "synthetic-ref-risk-transition-only")
	go func() { signal, err := owner.Assess(ctx, crossingRequest); done <- result{signal, err} }()
	joined := false
	t.Cleanup(func() {
		cancel()
		finish()
		if !joined {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Error("selected caller did not join")
			}
		}
	})
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("synthetic TLS provider did not start")
	}
	changeResult, err := policy.Execute(ctx, change)
	if err != nil || changeResult.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native policy transition did not commit", err)
	}
	finish()
	select {
	case crossed := <-done:
		joined = true
		if crossed.err == nil || crossed.signal.State != 0 {
			t.Fatal("policy transition during TLS IO returned usable evidence")
		}
	case <-ctx.Done():
		t.Fatal("selected provider did not finish")
	}
	if signal, err := owner.Assess(ctx, firstRequest); err == nil || signal.State != 0 {
		t.Fatal("stale numeric risk attribution accepted")
	}
	secondRequest := request(cfg.PolicyVersion, 4, configuredHIBPCandidate)
	second, err := owner.Assess(ctx, secondRequest)
	if err != nil || second.State != risk.SignalClean || second.ObservedAt != first.ObservedAt || second.ProviderValidUntil != first.ProviderValidUntil || second.Attempt == first.Attempt || calls.Load() != 2 {
		t.Fatal("policy transition renewed provider age or cached caller evidence", err)
	}
	assess(secondRequest, second, 4)
	after, err := policy.CurrentPolicy(ctx)
	if err != nil || after.Generation() != before.Generation()+1 || after.Binding().Version() != 4 || after.DigestKeyReference() != before.DigestKeyReference() || after.DigestKeyGeneration() != before.DigestKeyGeneration() {
		t.Fatal("actual current policy/key metadata changed incorrectly", err)
	}
	originalWire, err := json.Marshal(changeResult)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := policy.Recover(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	recoveredWire, err := json.Marshal(recovered)
	if err != nil || string(recoveredWire) != string(originalWire) {
		t.Fatal("Reference composition renewed original native receipt", err)
	}
	configurationID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	configurationChange, err := configuration.Prepare(ctx, configurationID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := configuration.Execute(ctx, configurationChange); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native configuration transition did not commit", err)
	}
	if signal, err := owner.Assess(ctx, secondRequest); err == nil || signal.State != 0 {
		t.Fatal("old provider configuration stayed selected")
	}
	nextRequest := request(nextCfg.PolicyVersion, 4, configuredHIBPCandidate)
	nextSignal, err := owner.Assess(ctx, nextRequest)
	if err != nil || nextSignal.State != risk.SignalClean || calls.Load() != 3 {
		t.Fatal("existing configuration switch/drain did not select next native provider", err)
	}
	assess(nextRequest, nextSignal, 4)
	if _, err := old.Assess(ctx, firstRequest); err == nil {
		t.Fatal("existing config handoff did not drain/close original client")
	}
	t.Logf("public native policy generation=%d/core4/key generation=%d; original cached age/validity and original receipt retained; existing config handoff selected next Client; loopback TLS calls=%d", after.Generation(), after.DigestKeyGeneration(), calls.Load())
}

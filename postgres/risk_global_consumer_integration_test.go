//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// riskGlobalCompromise commits one real global compromise through the native
// service and returns its identity/risk consumer scope and frozen contract.
func riskGlobalCompromise(t *testing.T) (context.Context, *database.Pool, RiskGlobalConsumerScope, StatusConsumerContract, map[string]StatusConsumerContract) {
	return riskGlobalCascade(t, identity.GlobalAuthorityCompromise)
}

func riskGlobalCascade(t *testing.T, reason identity.GlobalAuthorityAdvanceReason) (context.Context, *database.Pool, RiskGlobalConsumerScope, StatusConsumerContract, map[string]StatusConsumerContract) {
	t.Helper()
	ctx, pool, repo := newAccountAuthorityStore(t)
	base := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	source := GlobalAuthorityCascadeMigrationSource{Base: DirectoryAuthorityMigrationSource{
		Base: base, Version: 13, GlobalAuthorityID: "deployment-a", TenantIDs: []identity.TenantID{"control-plane", "tenant-a"},
	}, Version: 14}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authorizationSchema, err := authority.AuthoritySchemaMigration(2)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := (OAuthProxyGlobalConsumerMigrationSource{Version: 15}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := (RiskGlobalConsumerMigrationSource{Version: 17}).Load(ctx)
	if err != nil || len(risk) != 2 {
		t.Fatal("risk global consumer migration", err)
	}
	for _, sql := range []string{history[len(history)-2].UpSQL(), history[len(history)-1].UpSQL(), authorizationSchema.Up, proxy[0].UpSQL(), proxy[1].UpSQL(), risk[0].UpSQL(), risk[1].UpSQL(), `
CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,succeeded boolean NOT NULL DEFAULT false);
CREATE TABLE public.identity_test_global_lifecycle(
 event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,partition_id text NOT NULL,user_id text NOT NULL,
 operation text NOT NULL,event_type text NOT NULL,subject_type text NOT NULL,subject_id text NOT NULL,
 before_version numeric NOT NULL,after_version numeric NOT NULL,cascade_id text NOT NULL,generation numeric NOT NULL,occurred_at timestamptz NOT NULL);`} {
		if _, err := pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal("install global compromise fixture", err)
		}
	}
	bootstrap, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bootstrap.Rollback(ctx)
	if _, err := authority.InitializeAuthority(ctx, bootstrap, authority.AuthorityScope{TenantID: "control-plane", PolicyNamespace: "global-operators", SubjectID: "global-operator"}, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	contracts := make(map[string]StatusConsumerContract)
	for _, consumer := range GlobalAuthorityAdvanceConsumers() {
		contracts[consumer] = StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("global-test:" + consumer))}
	}
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	registry, err := NewContributorRegistry([]Contributor{repo, &globalAuthorityAuditPhase{}, &globalAuthorityLifecyclePhase{}})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewGlobalAuthorityAdvanceService(coordinator, repo, GlobalAuthorityAdvanceServiceConfig{
		ControlPlaneTenantID: "control-plane", GlobalAuthorityID: "deployment-a", ActorID: "global-operator",
		ActorPolicyNamespace: "global-operators", PolicyID: "global-authority-operators", Policy: policy, RetentionPolicyVersion: 1, ConsumerContracts: contracts,
	})
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	committed, err := service.Advance(ctx, GlobalAuthorityAdvanceRequest{CommandID: command, ExpectedGlobalVersion: 1, ActorVersion: 1, Reason: reason,
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: "control-plane", Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "global-operator"},
			Action: identity.GlobalAuthorityAdvanceOperation, Resource: authorization.Resource{Type: "identity.deployment-authority", ID: "deployment-a"},
		}}})
	if err != nil || committed.GlobalAuthorityAdvance == nil {
		t.Fatal("global compromise did not commit", err)
	}
	scope := RiskGlobalConsumerScope{AuthorityID: "deployment-a", CascadeID: committed.GlobalAuthorityAdvance.CascadeID, SourceCommandID: command}
	return ctx, pool, scope, contracts["identity/risk"], contracts
}

func TestRiskGlobalConsumerAcknowledgesOriginalCompromiseOnce(t *testing.T) {
	ctx, pool, scope, contract, contracts := riskGlobalCompromise(t)
	state := func() (string, *time.Time) {
		t.Helper()
		var s string
		var at *time.Time
		if err := pool.Raw().QueryRow(ctx, `SELECT state,acknowledged_at FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/risk'`, string(scope.CascadeID)).Scan(&s, &at); err != nil {
			t.Fatal(err)
		}
		return s, at
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := LockRiskGlobalConsumer(ctx, tx, scope, contract)
	if err != nil || admission.BeforeVersion != 1 || admission.AfterVersion != 2 || admission.RequestedAt.IsZero() || !admission.AcknowledgedAt.IsZero() {
		t.Fatal("original compromise admission not readable", err)
	}
	_ = tx.Rollback(ctx)

	foreign, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// Foreign contracts, cascades and commands never admit.
	for name, bad := range map[string]func() (RiskGlobalConsumerScope, StatusConsumerContract){
		"proxy-contract": func() (RiskGlobalConsumerScope, StatusConsumerContract) {
			return scope, contracts["identity/oauth/proxy"]
		},
		"foreign-command": func() (RiskGlobalConsumerScope, StatusConsumerContract) {
			s := scope
			s.SourceCommandID = foreign
			return s, contract
		},
		"foreign-authority": func() (RiskGlobalConsumerScope, StatusConsumerContract) {
			s := scope
			s.AuthorityID = "deployment-b"
			return s, contract
		},
	} {
		s, c := bad()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var forbidden identity.ForbiddenError
		if _, err := AcknowledgeRiskGlobalConsumer(ctx, tx, s, c); !errors.As(err, &forbidden) {
			t.Fatal("foreign selection acknowledged identity/risk", name, err)
		}
		_ = tx.Rollback(ctx)
	}
	if s, at := state(); s != "pending" || at != nil {
		t.Fatal("refused acknowledgements changed the consumer", s)
	}

	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	acked, err := AcknowledgeRiskGlobalConsumer(ctx, tx, scope, contract)
	if err != nil || acked.AcknowledgedAt.IsZero() {
		t.Fatal("identity/risk acknowledgement failed", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	s, at := state()
	if s != "applied" || at == nil || !at.UTC().Equal(acked.AcknowledgedAt) {
		t.Fatal("acknowledgement not durable", s)
	}
	// Replay returns the original acknowledgement unchanged.
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := AcknowledgeRiskGlobalConsumer(ctx, tx, scope, contract)
	if err != nil || !replay.AcknowledgedAt.Equal(acked.AcknowledgedAt) {
		t.Fatal("acknowledgement replay changed the original", err)
	}
	_ = tx.Commit(ctx)
	// The proxy consumer is untouched.
	var proxy string
	if err := pool.Raw().QueryRow(ctx, `SELECT state FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/oauth/proxy'`, string(scope.CascadeID)).Scan(&proxy); err != nil || proxy != "pending" {
		t.Fatal("risk acknowledgement changed another consumer", proxy, err)
	}
	// The constraint admits applied only with a durable acknowledgement time.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.global_authority_consumers SET acknowledged_at=NULL WHERE cascade_id=$1 AND consumer_id='identity/risk'`, string(scope.CascadeID)); err == nil {
		t.Fatal("applied risk consumer without acknowledgement time accepted")
	}
	// Any other consumer still cannot be applied by a risk-shaped row.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.global_authority_consumers SET state='applied',acknowledged_at=clock_timestamp() WHERE cascade_id=$1 AND consumer_id='identity/session'`, string(scope.CascadeID)); err == nil {
		t.Fatal("an unsupported consumer was applied")
	}
}

func TestRiskGlobalConsumerRefusesForeignCascadesAndSerializes(t *testing.T) {
	ctx, pool, scope, contract, contracts := riskGlobalCompromise(t)
	acknowledge := func(s RiskGlobalConsumerScope, c StatusConsumerContract) (RiskGlobalConsumerAdmission, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		admission, err := AcknowledgeRiskGlobalConsumer(ctx, tx, s, c)
		if err == nil {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		return admission, err
	}
	foreign, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	wrong := scope
	wrong.CascadeID = foreign
	var forbidden identity.ForbiddenError
	if _, err := acknowledge(wrong, contract); !errors.As(err, &forbidden) {
		t.Fatal("foreign cascade ID acknowledged identity/risk", err)
	}

	// The proxy consumer still drains and acknowledges under the v2 shape.
	proxyScope := OAuthProxyGlobalConsumerScope{AuthorityID: scope.AuthorityID, CascadeID: scope.CascadeID, SourceCommandID: scope.SourceCommandID}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareOAuthProxyGlobalConsumer(ctx, tx, proxyScope, contracts["identity/oauth/proxy"], time.Millisecond)
	if err != nil || prepared.DrainAfter.IsZero() {
		t.Fatal("proxy drain under the v2 shape", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	proxyAck, err := AcknowledgeOAuthProxyGlobalConsumer(ctx, tx, proxyScope, contracts["identity/oauth/proxy"])
	if err != nil || proxyAck.AcknowledgedAt.IsZero() {
		t.Fatal("proxy acknowledgement under the v2 shape", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// Concurrent acknowledgements serialize on the consumer row: both succeed
	// with the one original acknowledgement time.
	type result struct {
		admission RiskGlobalConsumerAdmission
		err       error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				results <- result{err: err}
				return
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			admission, err := AcknowledgeRiskGlobalConsumer(ctx, tx, scope, contract)
			if err == nil {
				err = tx.Commit(ctx)
			}
			results <- result{admission, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || first.admission.AcknowledgedAt.IsZero() || !first.admission.AcknowledgedAt.Equal(second.admission.AcknowledgedAt) {
		t.Fatal("concurrent acknowledgements did not serialize to one", first.err, second.err)
	}
}

func TestRiskGlobalConsumerRefusesLogoutCascade(t *testing.T) {
	ctx, pool, scope, contract, _ := riskGlobalCascade(t, identity.GlobalAuthorityLogout)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var forbidden identity.ForbiddenError
	if _, err := AcknowledgeRiskGlobalConsumer(ctx, tx, scope, contract); !errors.As(err, &forbidden) {
		t.Fatal("compromise acknowledgement accepted a logout cascade", err)
	}
	_ = tx.Rollback(ctx)
	// The logout acknowledgement admits exactly this cascade, once.
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	acked, err := AcknowledgeRiskGlobalLogoutConsumer(ctx, tx, scope, contract)
	if err != nil || acked.AcknowledgedAt.IsZero() {
		t.Fatal("logout acknowledgement failed", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := AcknowledgeRiskGlobalLogoutConsumer(ctx, tx, scope, contract)
	if err != nil || !replay.AcknowledgedAt.Equal(acked.AcknowledgedAt) {
		t.Fatal("logout acknowledgement replay changed the original", err)
	}
	_ = tx.Rollback(ctx)
	// No global cascade can terminalize today: the cascade row admits only
	// 'pending', so unacknowledged logout consumers block no completion.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.global_authority_cascades SET state='completed' WHERE cascade_id=$1`, string(scope.CascadeID)); err == nil {
		t.Fatal("a global cascade reached a terminal state")
	}
}

func TestRiskGlobalLogoutConsumerRefusesCompromiseCascade(t *testing.T) {
	ctx, pool, scope, contract, _ := riskGlobalCompromise(t)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var forbidden identity.ForbiddenError
	if _, err := AcknowledgeRiskGlobalLogoutConsumer(ctx, tx, scope, contract); !errors.As(err, &forbidden) {
		t.Fatal("logout acknowledgement accepted a compromise cascade", err)
	}
}

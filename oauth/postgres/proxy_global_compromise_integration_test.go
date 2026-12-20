//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestProxyProductionCompromiseDeniesAlreadyForwardedPreviewEnvelope(t *testing.T) {
	production, preview, request, _, _ := newProxyPreviewProviderAuthorityHandoff(t, selectProxyGlobalProfile(t))
	advanceProxyProductionGlobalAuthority(t, production)
	result, err := preview.service.Complete(preview.ctx, request)
	if err == nil || result.Session.CommitOutcome == identity.CommitOutcomeCommitted {
		t.Fatal("production-only compromise allowed an already-forwarded envelope to create a preview session")
	}
	proxyPreviewSessionNoDelivery(t, result)
	proxyPreviewSessionState(t, preview, request.FlowID, false)
	proxyPreviewProductionHasNoIdentity(t, production)
}

func selectProxyGlobalProfile(t *testing.T) func(*proxyStartIntegration, *proxyPreviewSessionFixture, *ProviderAuthority) {
	t.Helper()
	return func(production *proxyStartIntegration, preview *proxyPreviewSessionFixture, authority *ProviderAuthority) {
		production.start.bindGlobal = true
		reader, err := NewProxyProductionAuthority(authority.pool, oneTapStartTenant, production.forward.config.ProductionDeployment, production.forward.config.GlobalAuthorityID, time.Second)
		if err != nil {
			t.Fatal("select exact production-primary reader", err)
		}
		preview.config.ProductionAuthority = reader
		preview.service, err = NewProxyPreviewServiceWithProviderAuthority(preview.completion, preview.config, authority)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestProxyProductionCompromiseAuthorityReadUnavailableDoesNotDeliver(t *testing.T) {
	production, preview, request, _, _ := newProxyPreviewProviderAuthorityHandoff(t, selectProxyGlobalProfile(t))
	if _, err := production.pool.Raw().Exec(production.ctx, `ALTER TABLE identity.global_authorities RENAME TO fixture_unavailable_global_authorities`); err != nil {
		t.Fatal(err)
	}
	result, err := preview.service.Complete(preview.ctx, request)
	if err == nil {
		t.Fatal("unavailable production primary authority disclosed a preview session")
	}
	proxyPreviewSessionNoDelivery(t, result)
	proxyPreviewSessionState(t, preview, request.FlowID, false)
	proxyPreviewProductionHasNoIdentity(t, production)
}

type proxyGlobalOperatorPolicy struct{}

func (proxyGlobalOperatorPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision}, nil
}

// The original native global command owns the epoch, pending consumer manifest,
// audit and outbox. Only the local issuer and platform policy are controlled.
func advanceProxyProductionGlobalAuthority(t *testing.T, production proxyStartIntegration, proxyContracts ...kernel.StatusConsumerContract) identity.CommandResult {
	t.Helper()
	ctx, pool := production.ctx, production.pool
	history, err := (kernel.GlobalAuthorityCascadeMigrationSource{Base: kernel.MigrationSource{}, Version: 90}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	actorSchema, err := authoritypg.AuthoritySchemaMigration(91)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{history[len(history)-1].UpSQL(), actorSchema.Up} {
		if _, err := pool.Raw().Exec(ctx, statement); err != nil {
			t.Fatal("install native production global transition history", err)
		}
	}
	proxyCustodyFenceInstall(t, ctx, pool, kernel.OAuthProxyGlobalConsumerMigrationSource{Version: 92})
	bootstrap, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bootstrap.Rollback(ctx)
	if _, err := authoritypg.InitializeAuthority(ctx, bootstrap, authoritypg.AuthorityScope{
		TenantID: oneTapStartTenant, PolicyNamespace: "global-operators", SubjectID: oneTapStartActor,
	}, time.Second); err != nil {
		t.Fatal("initialize native production operator", err)
	}
	if err := bootstrap.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{production.forward.directory, audits, lifecycle})
	if err != nil {
		t.Fatal(err)
	}
	config := production.forward.config.Coordinator
	config.AdmissionPolicy, config.QueryPolicy, config.FinalAuthentication = nil, nil, nil
	coordinator, err := kernel.NewCoordinator(pool, registry, config)
	if err != nil {
		t.Fatal(err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, id := range kernel.GlobalAuthorityAdvanceConsumers() {
		contracts[id] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("proxy-global-test:" + id))}
	}
	if len(proxyContracts) == 1 {
		contracts["identity/oauth/proxy"] = proxyContracts[0]
	}
	service, err := kernel.NewGlobalAuthorityAdvanceService(coordinator, production.forward.directory, kernel.GlobalAuthorityAdvanceServiceConfig{
		ControlPlaneTenantID: oneTapStartTenant, GlobalAuthorityID: production.forward.config.GlobalAuthorityID,
		ActorID: oneTapStartActor, ActorPolicyNamespace: "global-operators", PolicyID: "proxy-global-operator",
		Policy:                 kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: proxyGlobalOperatorPolicy{}, PolicyVersion: 9},
		RetentionPolicyVersion: 1, ConsumerContracts: contracts,
	})
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Advance(ctx, kernel.GlobalAuthorityAdvanceRequest{
		CommandID: command, ExpectedGlobalVersion: 1, ActorVersion: 1, Reason: identity.GlobalAuthorityCompromise,
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: oneTapStartTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: oneTapStartActor},
			Action:   identity.GlobalAuthorityAdvanceOperation,
			Resource: authorization.Resource{Type: "identity.deployment-authority", ID: authorization.ResourceID(production.forward.config.GlobalAuthorityID)},
		}},
	})
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.GlobalAuthorityAdvance == nil || result.GlobalAuthorityAdvance.AfterVersion != 2 {
		t.Fatal("original production global command did not commit", err)
	}
	return result
}

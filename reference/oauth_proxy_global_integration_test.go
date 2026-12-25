//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"net/http"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

const referenceProxyGlobalTest = "TestReferencePostgresOAuthProxyGlobalAuthority"

func TestReferencePostgresOAuthProxyGlobalAuthority(t *testing.T) {
	for _, name := range []string{"current", "production_compromise"} {
		t.Run(name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, oauthProxyPreview: true,
			}, true)
		})
	}
}

func (p *referenceOAuthProxyPreviewProof) configureGlobalProfile(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	f := newLiveStoresProfile(t, ctx, true, true)
	p.productionFixture = &f
	p.remote = true
	p.production.Start.BindProductionGlobalAuthority = true
	reader, err := oauthpg.NewProxyProductionAuthority(f.pool, p.production.Start.Preview.TenantID, p.production.Native.ProductionDeployment, p.production.Native.GlobalAuthorityID, time.Second)
	if err != nil {
		t.Fatal("select frozen production-primary directory reader", err)
	}
	c.OAuthProxyPreview.Native.ProductionAuthority = reader
	p.globalCompromise = t.Name() == referenceProxyGlobalTest+"/production_compromise"
}

func (p *referenceOAuthProxyPreviewProof) proveGlobalCompromise(t *testing.T, ctx context.Context, f liveStores, runtime *database.Pool, c reference.StoreConfiguration, features reference.FeatureSet, production *reference.OAuthProxyProduction, flow identity.PreAuthTransactionID, complete func() (*http.Response, []byte), sessions func() int64, before int64) {
	t.Helper()
	for _, role := range []struct {
		kind    kernel.OAuthProxyRetirementKind
		schema  string
		preview bool
	}{
		{kernel.OAuthProxyRetireProduction, p.production.Native.Schema, false},
		{kernel.OAuthProxyRetirePreview, c.SocialOAuth.Schema, true},
	} {
		pool := f.pool
		if role.preview {
			pool = p.previewPool
		}
		// The preview table carries the clock lead, so preview retirement uses
		// the lead retirement source; the plain one drops the base check.
		var retirement migrations.Source = oauthpg.ProxyRetirementMigrationSource{Schema: role.schema, Version: 100, Kind: role.kind}
		if role.preview {
			retirement = oauthpg.ProxyPreviewLeadRetirementMigrationSource{Schema: role.schema, Version: 100}
		}
		applyReferenceProxyMaintenanceSource(t, ctx, pool, retirement)
		applyReferenceProxyMaintenanceSource(t, ctx, pool, oauthpg.ProxyRetirementDrainMigrationSource{Schema: role.schema, Version: 103})
	}
	maintenance, err := features.OAuthProxyGlobalCompromise(production, f.pool)
	if err != nil {
		t.Fatal("select public Reference global proxy consumer", err)
	}
	// Like the existing provider-maintenance profile, the restricted native
	// callback owner may persist only its local bounded drain checkpoints. The
	// separate operator pool keeps all global-source/ack privileges.
	var runtimeRole string
	if err := runtime.Raw().QueryRow(ctx, `SELECT current_user`).Scan(&runtimeRole); err != nil {
		t.Fatal(err)
	}
	drain := pgx.Identifier{p.production.Native.Schema, "proxy_retirement_drains"}.Sanitize()
	if _, err := f.pool.Raw().Exec(ctx, "GRANT SELECT,INSERT,UPDATE ON "+drain+" TO "+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		t.Fatal("grant only native bounded drain custody", err)
	}
	result := advanceReferenceProxyGlobalAuthority(t, ctx, f, p.production, maintenance.Contract())
	scope := kernel.OAuthProxyGlobalConsumerScope{AuthorityID: p.production.Native.GlobalAuthorityID, CascadeID: result.GlobalAuthorityAdvance.CascadeID, SourceCommandID: result.Binding.CommandID}
	denied, _ := complete()
	if denied.StatusCode < 400 || len(denied.Cookies()) != 0 || denied.Header.Get("Location") != "" || sessions() != before {
		t.Fatal("production-only compromise created preview session authority", denied.StatusCode)
	}
	if _, err := maintenance.Acknowledge(ctx, scope); err == nil {
		t.Fatal("Reference acknowledged undrained origins")
	}
	time.Sleep(max(p.production.Native.MaximumDuration, c.SocialOAuth.MaximumDuration) + 10*time.Millisecond)
	for _, step := range []func(context.Context, kernel.OAuthProxyGlobalConsumerScope, uint16) (oauthpg.ProxyRetirementDrainProgress, error){maintenance.StepProduction, maintenance.StepPreview} {
		progress, err := step(ctx, scope, 1)
		if err != nil || !progress.Exhausted || progress.Retired != 1 {
			t.Fatal("Reference did not drain its actual selected origin", progress, err)
		}
	}
	ack, err := maintenance.Acknowledge(ctx, scope)
	if err != nil || ack.AcknowledgedAt.IsZero() {
		t.Fatal("Reference failed exact consumer acknowledgement", err)
	}
	retry, err := maintenance.Acknowledge(ctx, scope)
	if err != nil || retry != ack {
		t.Fatal("Reference acknowledgement did not survive exact retry", err)
	}
	denied, _ = complete()
	if denied.StatusCode < 400 || len(denied.Cookies()) != 0 || sessions() != before {
		t.Fatal("retired Reference envelope issued a session")
	}
	var noProductionIdentity bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*)=0 FROM identity.users) AND to_regclass('identity.accounts') IS NULL AND to_regnamespace('session_store') IS NULL`).Scan(&noProductionIdentity); err != nil || !noProductionIdentity {
		t.Fatal("global cleanup created production identity authority", err)
	}
	var retired bool
	if err := p.previewPool.Raw().QueryRow(ctx, `SELECT version=3 AND proof_ciphertext IS NULL FROM `+pgx.Identifier{c.SocialOAuth.Schema, "proxy_preview_bindings"}.Sanitize()+` WHERE flow_id=$1`, string(flow)).Scan(&retired); err != nil || !retired {
		t.Fatal("Reference preview did not erase original custody", err)
	}
}

func advanceReferenceProxyGlobalAuthority(t *testing.T, ctx context.Context, f liveStores, c reference.OAuthProxyProductionConfiguration, proxyContract kernel.StatusConsumerContract) identity.CommandResult {
	t.Helper()
	history, err := (kernel.GlobalAuthorityCascadeMigrationSource{Base: kernel.MigrationSource{}, Version: 1500}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal(err)
	}
	applyReferenceProxyMaintenanceSource(t, ctx, f.pool, kernel.OAuthProxyGlobalConsumerMigrationSource{Version: 1501})
	actorSchema, err := authoritypg.AuthoritySchemaMigration(91)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, actorSchema.Up); err != nil {
		t.Fatal(err)
	}
	bootstrap, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bootstrap.Rollback(ctx)
	if _, err := authoritypg.InitializeAuthority(ctx, bootstrap, authoritypg.AuthorityScope{TenantID: authorization.TenantID(c.Start.Preview.TenantID), PolicyNamespace: "global-operators", SubjectID: authorization.SubjectID(c.Native.Actor)}, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	repo, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: c.Native.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, audits, outbox})
	if err != nil {
		t.Fatal(err)
	}
	config := c.Native.Coordinator
	config.AdmissionPolicy, config.QueryPolicy, config.FinalAuthentication = nil, nil, nil
	coordinator, err := kernel.NewCoordinator(f.pool, registry, config)
	if err != nil {
		t.Fatal(err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, id := range kernel.GlobalAuthorityAdvanceConsumers() {
		contracts[id] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("reference-proxy-global:" + id))}
	}
	contracts["identity/oauth/proxy"] = proxyContract
	policy := referenceDeploymentAuthorityPolicy{partition: authorization.TenantID(c.Start.Preview.TenantID), actor: authorization.SubjectID(c.Native.Actor), authority: authorization.ResourceID(c.Native.GlobalAuthorityID)}
	service, err := kernel.NewGlobalAuthorityAdvanceService(coordinator, repo, kernel.GlobalAuthorityAdvanceServiceConfig{
		ControlPlaneTenantID: c.Start.Preview.TenantID, GlobalAuthorityID: c.Native.GlobalAuthorityID, ActorID: c.Native.Actor, ActorPolicyNamespace: "global-operators", PolicyID: "reference-proxy-global", Policy: kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: policy}, RetentionPolicyVersion: 1, ConsumerContracts: contracts,
	})
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Advance(ctx, kernel.GlobalAuthorityAdvanceRequest{CommandID: command, ExpectedGlobalVersion: 1, ActorVersion: 1, Reason: identity.GlobalAuthorityCompromise,
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: policy.partition, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: policy.actor}, Action: identity.GlobalAuthorityAdvanceOperation, Resource: authorization.Resource{Type: "identity.deployment-authority", ID: policy.authority}}},
	})
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.GlobalAuthorityAdvance == nil {
		t.Fatal("original global compromise did not commit", err)
	}
	return result
}

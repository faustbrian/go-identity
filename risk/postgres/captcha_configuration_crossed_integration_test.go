//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestCaptchaConfigurationCrossedCustodyNeverCallsProvider(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	change, key, currentConfig, nextConfig := configurationFixture(t)
	pool, cfg := siteFixtureWithProvisioning(t, ctx, true, []migrations.Source{CaptchaSiteConfigurationMigrationSource{Schema: change.site.config.Schema, Version: 60}, CaptchaSiteVerifierProvisioningSource{Change: change, Version: 61}})
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, Tenant: authorization.TenantID(cfg.TenantID), Action: authorization.Action(identity.CaptchaSiteConfigurationChangeOperation().OperationID), Resource: authorization.Resource{Type: kernel.CaptchaSiteResource, ID: authorization.ResourceID(cfg.SiteID)}}}
	scope := authority.AuthorityScope{TenantID: caller.Request.Tenant, PolicyNamespace: cfg.AuthorityNamespace, SubjectID: caller.Request.Subject.ID}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = authority.InitializeAuthority(ctx, tx, scope, time.Second); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: siteFixturePolicy{caller: caller}}
	cc := kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: policy, AdmissionPolicy: policy}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	exec, err := NewCaptchaSiteConfigurationChangeExecutor(CaptchaSiteConfigurationChangeExecutorConfig{Pool: pool, Change: change, Audit: audits, Lifecycle: outbox, Coordinator: cc, Caller: caller, RetentionPolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	flow := captchaFlowFixture()
	flow.Tenant = string(cfg.TenantID)
	currentIssuer, _, currentExecutor, currentCalls := configurationIssuer(t, pool, change, key, currentConfig, flow, cc)
	nextIssuer, _, nextExecutor, nextCalls := configurationIssuer(t, pool, change, key, nextConfig, flow, cc)
	checkCrossed := func(t *testing.T, profile risk.CaptchaEvidenceIssuerConfig, executor risk.CaptchaEvidenceExecutor, token string) {
		t.Helper()
		var before int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		issuer, calls := crossedConfigurationIssuer(t, profile, executor)
		trusted, err := risk.NewFlowContext(flow)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := identity.NewCommandID()
		intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(id), Flow: trusted}, []byte(token))
		if err != nil {
			t.Fatal(err)
		}
		result, issueErr := issuer.Issue(ctx, intent, []byte(token))
		if *calls != 0 {
			t.Error("crossed immutable verifier called provider before native custody rejection")
		}
		if result.Outcome != risk.EvidenceDenied || result.Evidence.Reference.Reveal() != "" {
			t.Error("crossed immutable verifier was not denied before provider", issueErr, result.Outcome)
		}
		var after int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands`).Scan(&after); err != nil || after != before {
			t.Error("crossed verifier left a new command/effect prefix", err)
		}
	}
	t.Run("next-issuer-current-repository", func(t *testing.T) { checkCrossed(t, nextConfig, currentExecutor, "crossed-next-before-change") })
	configurationIssue(t, ctx, currentIssuer, flow, "matching-current-before-change", risk.EvidenceCommitted)
	if *currentCalls != 1 {
		t.Fatal("matching current verifier did not verify exactly once")
	}
	id, _ := identity.NewCommandID()
	command, err := exec.Prepare(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := exec.Execute(ctx, command); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original config transition", err)
	}
	t.Run("current-issuer-next-repository", func(t *testing.T) { checkCrossed(t, currentConfig, nextExecutor, "crossed-current-after-change") })
	configurationIssue(t, ctx, nextIssuer, flow, "matching-next-after-change", risk.EvidenceCommitted)
	if *nextCalls != 1 {
		t.Fatal("matching next verifier did not verify exactly once")
	}
}

func crossedConfigurationIssuer(t *testing.T, profile risk.CaptchaEvidenceIssuerConfig, executor risk.CaptchaEvidenceExecutor) (risk.CaptchaEvidenceIssuer, *int) {
	t.Helper()
	profile.Executor, profile.Clock = executor, time.Now
	calls := new(int)
	profile.Verify = func(_ context.Context, req risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		*calls++
		now := time.Now().UTC()
		return risk.CaptchaObservation{Flow: req.Flow, CommandID: req.CommandID, Provider: "turnstile", Site: "fixture-site", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: profile.Hostnames[0]}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, nil
	}
	issuer, err := risk.NewCaptchaEvidenceIssuer(profile)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, calls
}

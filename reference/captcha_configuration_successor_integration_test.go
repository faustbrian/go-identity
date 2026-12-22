//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	reference "github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestManagedCaptchaConfigurationNativeReference(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	f := newLiveStoresProfile(t, ctx, true, true)
	if err := f.stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	site := riskpg.CaptchaSiteAuthorityConfig{Schema: f.config.Velocity.Schema, SiteID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: "AgICAgICAgICAgICAgICAg", Provider: "turnstile", Site: "configuration-fixture", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", PolicyID: "captcha-policy", PolicyVersion: 3, AuthorityNamespace: "captcha-site-admin", MaximumDuration: time.Second}
	pc := registrationRiskPolicyConfig(3, false)
	for i := range pc.Profiles {
		pc.Profiles[i].RequiredSignals = []string{"captcha", "status", "velocity"}
	}
	policy, err := risk.NewPolicy(pc)
	if err != nil {
		t.Fatal(err)
	}
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x41}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: site.Provider, Site: site.Site, APIProfile: site.APIProfile, ConfigurationVersion: site.ConfigurationVersion, MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x42}, 32), bytes.Repeat([]byte{0x43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	custody := func(host string) risk.CaptchaEvidenceCustody {
		t.Helper()
		c, err := risk.NewCaptchaEvidenceCustody(risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true}, Hostnames: []string{host}, Lifetime: time.Minute, Timeout: time.Second, Keys: []risk.EvidenceKey{key}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, Tenant: authorization.TenantID(site.TenantID), Action: authorization.Action(identity.CaptchaSiteConfigurationChangeOperation().OperationID), Resource: authorization.Resource{Type: kernel.CaptchaSiteResource, ID: authorization.ResourceID(site.SiteID)}}}
	selectedPolicy := &captchaReferenceConfigurationPolicy{caller: caller}
	query := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: selectedPolicy}
	config := reference.ManagedCaptchaConfiguration{Site: site, Initial: custody("first.example.invalid"), Current: custody("second.example.invalid"), Next: custody("third.example.invalid"), EvidenceKeys: []risk.EvidenceKey{key}, Caller: caller, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: query, AdmissionPolicy: query}, RetentionPolicyVersion: 1}
	deps := reference.ReferenceDependencies{PostgreSQL: f.pool}
	controls, err := reference.NewManagedCaptchaConfiguration(config, deps)
	if err != nil {
		t.Fatal("explicit Reference composition", err)
	}
	unchanged := config
	unchanged.Next = unchanged.Current
	if bad, err := reference.NewManagedCaptchaConfiguration(unchanged, deps); err == nil || bad != (reference.ManagedCaptchaConfigurationControls{}) {
		t.Fatal("unchanged verifier relabeled as successor")
	}

	// The native owners install through their migration sources; the audit preflight and authority schema are applied directly with Exec.
	if _, err := f.pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal(err)
	}
	authoritySchema, err := authority.AuthoritySchemaMigration(2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, authoritySchema.Up); err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	siteSource := reference.ManagedCaptchaConfigurationMigrationSource{Configuration: config, SiteVersion: 1, ConfigurationVersion: 2, ProvisioningVersion: 3, SuccessorVersion: 4, ValidationVersion: 5}
	for _, owner := range []struct {
		namespace string
		source    migrations.Source
	}{
		{"audit", referenceVelocityFiles(t, auditpg.Migrations())},
		{"outbox", referenceVelocityFiles(t, outboxpg.Migrations())},
		{"identity_outbox", identityoutbox.CanonicalLifecycleMigrationSource{}},
		{reference.ManagedCaptchaConfigurationMigrationNamespace, siteSource},
	} {
		native, err := backend.ForNamespace(owner.namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(owner.source, native)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("selected native migration history", err)
		}
		plan, err := runner.Plan(ctx)
		if err != nil || len(plan.Steps()) != 0 {
			t.Fatal("installed native history not ready", err)
		}
	}
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope := authority.AuthorityScope{TenantID: caller.Request.Tenant, PolicyNamespace: site.AuthorityNamespace, SubjectID: caller.Request.Subject.ID}
	if _, err := authority.InitializeAuthority(ctx, tx, scope, time.Second); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	prepare := func(executor *riskpg.CaptchaSiteConfigurationChangeExecutor) (identity.CommandID, identity.Command) {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		command, err := executor.Prepare(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return id, command
	}
	_, early := prepare(controls.Successor)
	if result, err := controls.Successor.Execute(ctx, early); err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("successor skipped original configuration", err)
	}
	// A rolled-back original command stays pending under its lease. The
	// successor executor's recovery must not execute it: the site keeps
	// revision 1 and no participant effect appears.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_captcha_configuration_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture audit rejection'; END$$;
CREATE TRIGGER reject_captcha_configuration_audit BEFORE INSERT ON audit.identity_command_bindings FOR EACH ROW EXECUTE FUNCTION public.reject_captcha_configuration_audit()`); err != nil {
		t.Fatal(err)
	}
	pendingID, pendingCommand := prepare(controls.Initial)
	if result, err := controls.Initial.Execute(ctx, pendingCommand); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("required audit failure committed the original configuration", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_captcha_configuration_audit ON audit.identity_command_bindings; DROP FUNCTION public.reject_captcha_configuration_audit()`); err != nil {
		t.Fatal(err)
	}
	if got, err := controls.Successor.Recover(ctx, pendingID); err == nil && got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("successor executor executed a pending original command")
	}
	var revision string
	var effects int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT revision::text FROM risk_store.captcha_site_authority),(SELECT count(*) FROM risk_store.captcha_configuration_effects)`).Scan(&revision, &effects); err != nil || revision != "1" || effects != 0 {
		t.Fatal("cross-executor recovery changed the pending site", revision, effects, err)
	}
	firstID, firstCommand := prepare(controls.Initial)
	first, err := controls.Initial.Execute(ctx, firstCommand)
	if err != nil || first.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original configuration transition", err)
	}
	nextID, nextCommand := prepare(controls.Successor)
	next, err := controls.Successor.Execute(ctx, nextCommand)
	if err != nil || next.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selected configuration successor", err)
	}
	assertEffects := func(wantDenied int) {
		t.Helper()
		// Premature and stale attempts are durably audited as denied; only the two
		// committed transitions own success audit, outbox and participant effects.
		var audits, denied, events, effects int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.records WHERE outcome=$1),(SELECT count(*) FROM audit.records WHERE outcome=$2),(SELECT count(*) FROM public.identity_outbox_bindings),(SELECT count(*) FROM risk_store.captcha_configuration_effects)`, int64(audit.OutcomeSucceeded), int64(audit.OutcomeDenied)).Scan(&audits, &denied, &events, &effects); err != nil || audits != 2 || denied != wantDenied || events != 2 || effects != 2 {
			t.Fatal("exact native configuration transitions did not retain two audit, outbox and participant effects", audits, denied, events, effects, err)
		}
	}
	assertEffects(1)
	// Recompose only from the actual original immutable custody. No current-row
	// reconstruction, new event IDs or provider traffic is needed for either result.
	rebuilt, err := reference.NewManagedCaptchaConfiguration(config, deps)
	if err != nil {
		t.Fatal(err)
	}
	for i, command := range []struct {
		executor *riskpg.CaptchaSiteConfigurationChangeExecutor
		id       identity.CommandID
		original identity.Command
		result   identity.CommandResult
	}{
		{rebuilt.Initial, firstID, firstCommand, first}, {rebuilt.Successor, nextID, nextCommand, next},
	} {
		if got, err := command.executor.Execute(ctx, command.original); err != nil || !reflect.DeepEqual(got, command.result) {
			t.Fatal("original retry changed", err)
		}
		if got, err := command.executor.Recover(ctx, command.id); err != nil || !reflect.DeepEqual(got, command.result) {
			t.Fatal("original recovery changed", err)
		}
		raw, _ := base64.RawURLEncoding.DecodeString(string(command.id))
		var payload []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, raw).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		event, err := identity.ParseLifecycleEnvelopeV1(payload)
		if err != nil {
			t.Fatal(err)
		}
		r := event.Record()
		if r.Schema != identity.LifecycleCaptchaConfigurationChangedV1 || r.CommandID != command.id || r.ConfigurationChanged.BeforeVersion != uint64(i+1) || r.AggregateVersion != uint64(i+2) {
			t.Fatal("canonical configuration event mismatch")
		}
	}
	// A terminal command's retained result is read back unchanged through the
	// shared Coordinator by either executor; neither can re-run or replace it.
	if got, err := rebuilt.Successor.Recover(ctx, firstID); err != nil || !reflect.DeepEqual(got, first) {
		t.Fatal("successor executor changed the original configuration result", err)
	}
	if got, err := rebuilt.Initial.Recover(ctx, nextID); err != nil || !reflect.DeepEqual(got, next) {
		t.Fatal("original executor changed the successor result", err)
	}
	_, again := prepare(rebuilt.Successor)
	if result, err := rebuilt.Successor.Execute(ctx, again); err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("successor applied a second change at revision three", err)
	}
	_, stale := prepare(rebuilt.Initial)
	if result, err := rebuilt.Initial.Execute(ctx, stale); err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("predecessor allowed to change revision three", err)
	}
	selectedPolicy.denied = true
	if _, err := rebuilt.Initial.Recover(ctx, firstID); err == nil {
		t.Fatal("withdrawn current authorization recovered predecessor")
	}
	if _, err := rebuilt.Successor.Recover(ctx, nextID); err == nil {
		t.Fatal("withdrawn current authorization recovered successor")
	}
	assertEffects(3)
}

type captchaReferenceConfigurationPolicy struct {
	caller authorization.DecisionContext
	denied bool
}

func (p *captchaReferenceConfigurationPolicy) Decide(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	r, w := dc.Request, p.caller.Request
	out := authorization.Deny
	if !p.denied && dc.PolicyRevision == p.caller.PolicyRevision && r.Subject.ID == w.Subject.ID && r.Subject.Kind == w.Subject.Kind && r.Tenant == w.Tenant && r.Action == w.Action && r.Resource.Type == w.Resource.Type && r.Resource.ID == w.Resource.ID {
		out = authorization.Allow
	}
	return authorization.Decision{Outcome: out, Revision: p.caller.PolicyRevision}, nil
}

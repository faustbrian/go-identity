//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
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
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

type configurationOutboxFailure struct {
	kernel.CanonicalCaptchaConfigurationLifecycleContributor
}

func (o configurationOutboxFailure) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	if err := o.CanonicalCaptchaConfigurationLifecycleContributor.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
func (o configurationOutboxFailure) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return o.CanonicalCaptchaConfigurationLifecycleContributor.(kernel.RecoveryContributor).RecoverParticipant(ctx, w)
}

func TestCaptchaConfigurationChangeNativeProduction(t *testing.T) {
	for _, variant := range []string{"happy-current-denial", "audit-rollback", "outbox-rollback", "stale-original-retry", "busy-original-retry", "disabled-terminal"} {
		t.Run(variant, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			change, key, oldConfig, nextConfig := configurationFixture(t)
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
			a, err := auditpg.NewIdentityContributor(auditpg.Config{})
			if err != nil {
				t.Fatal(err)
			}
			o, err := identityoutbox.NewContributor()
			if err != nil {
				t.Fatal(err)
			}
			canonical, ok := any(o).(kernel.CanonicalCaptchaConfigurationLifecycleContributor)
			if !ok {
				t.Fatal("production adapter has no exact config-change lifecycle capability")
			}
			var audits kernel.AuditContributor = a
			var lifecycle kernel.LifecycleContributor = canonical
			if variant == "audit-rollback" {
				audits = captchaProductionAuditFailure{a}
			}
			if variant == "outbox-rollback" {
				lifecycle = configurationOutboxFailure{canonical}
			}
			executorConfig := CaptchaSiteConfigurationChangeExecutorConfig{Pool: pool, Change: change, Audit: audits, Lifecycle: lifecycle, Coordinator: cc, Caller: caller, RetentionPolicyVersion: 1}
			exec, err := NewCaptchaSiteConfigurationChangeExecutor(executorConfig)
			if err != nil {
				t.Fatal("selected native configuration owner", err)
			}
			bad := executorConfig
			bad.Lifecycle = &issuanceOutbox{}
			if _, err := NewCaptchaSiteConfigurationChangeExecutor(bad); err == nil {
				t.Fatal("selected canonical config silently downgraded")
			}
			id, _ := identity.NewCommandID()
			command, err := exec.Prepare(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			var staleConfiguration identity.Command
			if variant == "happy-current-denial" {
				staleID, _ := identity.NewCommandID()
				staleConfiguration, err = exec.Prepare(ctx, staleID)
				if err != nil {
					t.Fatal(err)
				}
			}
			raw, _ := base64.RawURLEncoding.DecodeString(string(id))
			if variant == "busy-original-retry" {
				s, _ := command.Feature()
				p, err := exec.executor.plan(command)
				if err != nil {
					t.Fatal(err)
				}
				_, observed, err := exec.executor.coordinator.ReserveCommand(ctx, s.Binding, command, p)
				if err != nil || observed.Outcome != identity.CommitOutcomeInProgress {
					t.Fatal("original busy claim", err)
				}
				before := siteRetrySnapshot(t, ctx, pool, raw, true)
				retry, err := exec.Execute(ctx, command)
				if err != nil || retry.Outcome != observed.Outcome || retry.RetryAfter <= 0 || retry.RetryAfter > observed.RetryAfter {
					t.Fatal("busy retry lost original metadata", err)
				}
				observed.RetryAfter, retry.RetryAfter = 0, 0
				if !reflect.DeepEqual(retry, observed) || siteRetrySnapshot(t, ctx, pool, raw, true) != before {
					t.Fatal("busy retry renewed or mutated original")
				}
				assertConfigurationFingerprintConflict(t, ctx, exec, change, command)
				return
			}
			if variant == "stale-original-retry" {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = authority.AdvanceAuthority(ctx, tx, scope, 1, time.Second); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				if err = tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				original, originalErr := exec.Execute(ctx, command)
				if original.Outcome != identity.CommitOutcomeNotCommitted || originalErr == nil {
					t.Fatal("stale publisher changed verifier", originalErr)
				}
				before := siteRetrySnapshot(t, ctx, pool, raw, true)
				retry, retryErr := exec.Execute(ctx, command)
				if !reflect.DeepEqual(original, retry) || reflect.TypeOf(originalErr) != reflect.TypeOf(retryErr) || siteRetrySnapshot(t, ctx, pool, raw, true) != before {
					t.Fatal("terminal negative retry lost original metadata or changed effects", retryErr)
				}
				assertConfigurationFingerprintConflict(t, ctx, exec, change, command)
				assertConfigurationState(t, ctx, pool, raw, "1", true, 0)
				return
			}
			if variant == "disabled-terminal" {
				dc := caller.Clone()
				dc.Request.Action = authorization.Action(identity.CaptchaSiteDisableOperation().OperationID)
				dp := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: siteFixturePolicy{caller: dc}}
				dcc := cc
				dcc.QueryPolicy, dcc.AdmissionPolicy = dp, dp
				disable, err := NewCaptchaSiteDisableExecutor(CaptchaSiteDisableExecutorConfig{Pool: pool, Authority: change.site, Audit: a, Lifecycle: o, Coordinator: dcc, Caller: dc, RetentionPolicyVersion: 1})
				if err != nil {
					t.Fatal(err)
				}
				did, _ := identity.NewCommandID()
				dcCommand, err := disable.Prepare(ctx, did)
				if err != nil {
					t.Fatal(err)
				}
				if r, err := disable.Execute(ctx, dcCommand); err != nil || r.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("legacy disable on expanded schema", err)
				}
				if r, err := exec.Execute(ctx, command); err == nil || r.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("configuration command re-enabled disabled site")
				}
				assertConfigurationState(t, ctx, pool, raw, "2", false, 0)
				if _, err := pool.Raw().Exec(ctx, `UPDATE risk_store.captcha_site_authority SET enabled=true`); err == nil {
					t.Fatal("disabled authority was not terminal")
				}
				return
			}
			flow := captchaFlowFixture()
			flow.Tenant = string(cfg.TenantID)
			oldIssuer, oldRepo, oldCapture, oldCalls := configurationIssuer(t, pool, change, key, oldConfig, flow, cc)
			nextIssuer, nextRepo, nextCapture, nextCalls := configurationIssuer(t, pool, change, key, nextConfig, flow, cc)
			oldIssued := configurationIssue(t, ctx, oldIssuer, flow, "before-change", risk.EvidenceCommitted)
			originalPrepared := oldCapture.prepared
			configurationIssue(t, ctx, nextIssuer, flow, "before-new-config", risk.EvidenceDenied)
			if *nextCalls != 0 {
				t.Fatal("future verifier contacted provider before current authority")
			}
			result, executeErr := exec.Execute(ctx, command)
			if variant != "happy-current-denial" {
				if executeErr == nil || result.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("required effect failure committed config")
				}
				assertConfigurationState(t, ctx, pool, raw, "1", true, 0)
				return
			}
			if executeErr != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("atomic native config change", executeErr)
			}
			assertConfigurationState(t, ctx, pool, raw, "2", true, 1)
			var payload []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, raw).Scan(&payload); err != nil {
				t.Fatal(err)
			}
			event, err := identity.ParseLifecycleEnvelopeV1(payload)
			if err != nil || event.Record().Schema != identity.LifecycleCaptchaConfigurationChangedV1 || event.Record().ConfigurationChanged.BeforeVersion != 1 || event.Record().AggregateVersion != 2 || event.Record().CommandID != id {
				t.Fatal("exact causal canonical configuration event", err)
			}
			before := siteRetrySnapshot(t, ctx, pool, raw, true)
			if retry, err := exec.Execute(ctx, command); err != nil || retry.Outcome != identity.CommitOutcomeCommitted || siteRetrySnapshot(t, ctx, pool, raw, true) != before {
				t.Fatal("original committed retry duplicated config effects", err)
			}
			assertConfigurationFingerprintConflict(t, ctx, exec, change, command)
			foreign, _ := command.Feature()
			foreign.Binding.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
			foreignCommand, err := identity.NewFeatureCommand(foreign)
			if err != nil {
				t.Fatal(err)
			}
			if r, err := exec.Execute(ctx, foreignCommand); err == nil || r.Outcome == identity.CommitOutcomeCommitted || siteRetrySnapshot(t, ctx, pool, raw, true) != before {
				t.Fatal("foreign tenant changed original configuration/effects")
			}
			staleResult, staleErr := exec.Execute(ctx, staleConfiguration)
			if staleErr == nil || staleResult.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("stale configuration revision executed twice", staleErr)
			}
			staleSpec, _ := staleConfiguration.Feature()
			staleRaw, _ := base64.RawURLEncoding.DecodeString(string(staleSpec.Binding.CommandID))
			assertConfigurationState(t, ctx, pool, staleRaw, "2", true, 0)
			beforeCalls := *oldCalls
			configurationIssue(t, ctx, oldIssuer, flow, "old-after-change", risk.EvidenceDenied)
			if *oldCalls != beforeCalls {
				t.Fatal("old immutable verifier called provider after config change")
			}
			oldCustody, _ := risk.NewCaptchaEvidenceCustody(oldConfig)
			oldIssue, err := oldCustody.RestoreCaptchaIssue(originalPrepared)
			if err != nil {
				t.Fatal(err)
			}
			oldRecord, err := oldIssue.Materialize(oldIssued.Evidence.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			oldConfig.Clock = time.Now
			assertSiteProofDenied(t, ctx, pool, oldRepo, oldConfig, oldIssue, oldRecord)
			nextCustody, _ := risk.NewCaptchaEvidenceCustody(nextConfig)
			if _, err := nextCustody.RestoreCaptchaIssue(originalPrepared); err == nil {
				t.Fatal("old proof restored under new immutable verifier")
			}
			issued := configurationIssue(t, ctx, nextIssuer, flow, "new-after-change", risk.EvidenceCommitted)
			if *nextCalls != 1 {
				t.Fatal("new verifier did not make exactly one provider verification")
			}
			nextIssue, err := nextCustody.RestoreCaptchaIssue(nextCapture.prepared)
			if err != nil {
				t.Fatal(err)
			}
			nextRecord, err := nextIssue.Materialize(issued.Evidence.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			nextConfig.Clock = time.Now
			testNativeCaptchaUse(t, ctx, pool, nextRepo, nextConfig, nextIssue, nextRecord, "native-domain-success")
				configurationIssue(t, ctx, nextIssuer, flow, "before-change", risk.EvidenceDenied)
		})
	}
}

// Reuse existing actual native issuance; only the bounded provider protocol is
// a task-owned fixture. It returns the selected immutable host, never caller labels.
func configurationIssuer(t *testing.T, pool *database.Pool, change *CaptchaSiteConfigurationChange, key risk.EvidenceKey, profile risk.CaptchaEvidenceIssuerConfig, flow risk.FlowContextInput, cc kernel.CoordinatorConfig) (risk.CaptchaEvidenceIssuer, *Repository, *captchaSubmissionCapture, *int) {
	t.Helper()
	custody, err := risk.NewCaptchaEvidenceCustody(profile)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := NewRepository(Config{Schema: change.site.config.Schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true, CaptchaSiteConfiguration: change})
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "captcha-service"}, Tenant: authorization.TenantID(flow.Tenant), Action: "identity.risk.captcha-issue", Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flow.AnonymousFlow)}}}
	cc.QueryPolicy = &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: &captchaFlowPolicy{flow: flow, caller: caller}}
	cc.AdmissionPolicy = &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: &captchaFlowPolicy{flow: flow, caller: caller, admission: true}}
	exec, err := NewCaptchaExecutor(CaptchaExecutorConfig{Flow: flow, Executor: ExecutorConfig{Pool: pool, Repository: repo, Audit: &issuanceAudit{}, Lifecycle: &issuanceOutbox{}, Coordinator: cc, Caller: caller, PolicyID: "captcha-policy", RetentionPolicyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	capture := &captchaSubmissionCapture{delegate: exec}
	profile.Executor = capture
	profile.Clock = time.Now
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
	return issuer, repo, capture, calls
}

func configurationIssue(t *testing.T, ctx context.Context, issuer risk.CaptchaEvidenceIssuer, flow risk.FlowContextInput, token string, want risk.EvidenceOutcome) risk.CaptchaEvidenceResult {
	t.Helper()
	trusted, err := risk.NewFlowContext(flow)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(id), Flow: trusted}, []byte(token))
	if err != nil {
		t.Fatal(err)
	}
	result, err := issuer.Issue(ctx, intent, []byte(token))
	if result.Outcome != want {
		t.Fatal("selected verifier outcome", err, result.Outcome, want)
	}
	return result
}

func assertConfigurationState(t *testing.T, ctx context.Context, pool *database.Pool, command []byte, want string, wantEnabled bool, effects int) {
	t.Helper()
	var revision string
	var enabled bool
	var audits, outbox int
	if err := pool.Raw().QueryRow(ctx, `SELECT revision::text,enabled,(SELECT count(*) FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id WHERE b.command_id=$1 AND r.outcome=1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1) FROM risk_store.captcha_site_authority`, command).Scan(&revision, &enabled, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	if revision != want || enabled != wantEnabled || audits != effects || outbox != effects {
		t.Fatal("site/audit/outbox were not atomic", revision, enabled, audits, outbox)
	}
}
func assertConfigurationFingerprintConflict(t *testing.T, ctx context.Context, exec *CaptchaSiteConfigurationChangeExecutor, change *CaptchaSiteConfigurationChange, original identity.Command) {
	t.Helper()
	s, _ := original.Feature()
	changed, err := change.PrepareChange(s.Binding, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = exec.Execute(ctx, changed)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) {
		t.Fatal("changed original event escaped fingerprint fence", err)
	}
}

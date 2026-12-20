//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	httpclient "github.com/faustbrian/go-http-client/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/captcha"
	"github.com/faustbrian/go-identity/risk/captcha/recaptcha"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

type secretLoopbackTransport struct {
	target *url.URL
	next   http.RoundTripper
}

func (s secretLoopbackTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != "https://www.google.com/recaptcha/api/siteverify" {
		return nil, errors.New("unexpected provider fixture endpoint")
	}
	copy := r.Clone(r.Context())
	copy.URL.Scheme, copy.URL.Host = s.target.Scheme, s.target.Host
	copy.Host = s.target.Host
	response, err := s.next.RoundTrip(copy)
	if response != nil {
		response.Request = r
	}
	return response, err
}
func secretProvider(t *testing.T, p risk.CaptchaSecretVerifierProfile, key risk.EvidenceKey, secret string) (risk.CaptchaSecretVerifier, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.ParseForm() != nil || r.PostForm.Get("secret") != secret || len(r.PostForm) != 2 || r.PostForm.Get("response") == "" {
			t.Error("provider did not receive its own bounded credential/form")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "challenge_ts": time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano), "hostname": p.Hostnames[0], "action": p.ExpectedAction, "score": 0.9, "error-codes": []string{}})
	}))
	t.Cleanup(server.Close)
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := httpclient.New(httpclient.Config{Transport: secretLoopbackTransport{address, server.Client().Transport}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.Close() })
	client, err := recaptcha.New(recaptcha.Config{Endpoint: p.Endpoint, UserAgent: p.UserAgent, ResponseBytes: p.ResponseBytes, Secret: []byte(secret), Profile: captcha.Config{Provider: p.Provider, API: p.API, Version: p.Version, Tier: p.Tier, APIProfile: p.APIProfile, SiteKey: p.Site, ConfigurationVersion: p.ConfigurationVersion, Hostnames: p.Hostnames, ExpectedAction: p.ExpectedAction, MaxTokenBytes: p.MaxTokenBytes, MaxConcurrent: p.MaxConcurrent, Timeout: p.Timeout, Lifetime: p.Lifetime, ChallengeMaxAge: p.ChallengeMaxAge}}, transport, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := client.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	bound, err := client.SecretVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	return bound, calls
}

type secretOutboxFailure struct {
	kernel.CanonicalCaptchaSecretLifecycleContributor
}

func (o secretOutboxFailure) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	if err := o.CanonicalCaptchaSecretLifecycleContributor.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
func (o secretOutboxFailure) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return o.CanonicalCaptchaSecretLifecycleContributor.(kernel.RecoveryContributor).RecoverParticipant(ctx, w)
}

func TestCaptchaProviderSecretRotationNativeProduction(t *testing.T) {
	for _, variant := range []string{"happy-denials-replay", "audit-rollback", "outbox-rollback", "stale-original-retry", "busy-original-retry", "disabled-terminal"} {
		t.Run(variant, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			site, key, p, oldConfig, nextConfig := secretNativeConfiguration(t)
			oldBound, oldCalls := secretProvider(t, p, key, "synthetic-old-provider-secret")
			nextBound, nextCalls := secretProvider(t, p, key, "synthetic-next-provider-secret")
			oldConfig.SecretVerifier, nextConfig.SecretVerifier = oldBound, nextBound
			oldCustody, err := risk.NewCaptchaEvidenceCustody(oldConfig)
			if err != nil {
				t.Fatal(err)
			}
			nextCustody, err := risk.NewCaptchaEvidenceCustody(nextConfig)
			if err != nil {
				t.Fatal(err)
			}
			rotation, err := NewCaptchaSiteSecretRotation(CaptchaSiteSecretRotationConfig{Authority: site, Current: oldCustody, Next: nextCustody, EvidenceKeys: []risk.EvidenceKey{key}})
			if err != nil {
				t.Fatal(err)
			}
			pool, _ := siteFixtureWithProvisioning(t, ctx, true, []migrations.Source{CaptchaSiteConfigurationMigrationSource{Schema: site.config.Schema, Version: 60}, CaptchaSiteSecretMigrationSource{Schema: site.config.Schema, Version: 70}, CaptchaSiteSecretProvisioningSource{Rotation: rotation, Version: 71}})
			cfg := site.config
			caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, Tenant: authorization.TenantID(cfg.TenantID), Action: authorization.Action(identity.CaptchaSiteSecretRotateOperation().OperationID), Resource: authorization.Resource{Type: kernel.CaptchaSiteResource, ID: authorization.ResourceID(cfg.SiteID)}}}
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
			canonical, ok := any(o).(kernel.CanonicalCaptchaSecretLifecycleContributor)
			if !ok {
				t.Fatal("real adapter lacks exact secret lifecycle")
			}
			var audits kernel.AuditContributor = a
			var lifecycle kernel.LifecycleContributor = canonical
			if variant == "audit-rollback" {
				audits = captchaProductionAuditFailure{a}
			}
			if variant == "outbox-rollback" {
				lifecycle = secretOutboxFailure{canonical}
			}
			execConfig := CaptchaSiteSecretRotateExecutorConfig{Pool: pool, Rotation: rotation, Audit: audits, Lifecycle: lifecycle, Coordinator: cc, Caller: caller, RetentionPolicyVersion: 1}
			exec, err := NewCaptchaSiteSecretRotateExecutor(execConfig)
			if err != nil {
				t.Fatal(err)
			}
			legacy := execConfig
			legacy.Lifecycle = &issuanceOutbox{}
			if _, err := NewCaptchaSiteSecretRotateExecutor(legacy); err == nil {
				t.Fatal("secret rotation admitted legacy fallback")
			}
			id, _ := identity.NewCommandID()
			command, err := exec.Prepare(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := base64.RawURLEncoding.DecodeString(string(id))
			if variant == "busy-original-retry" {
				s, _ := command.Feature()
				plan, err := exec.executor.plan(command)
				if err != nil {
					t.Fatal(err)
				}
				_, original, err := exec.executor.coordinator.ReserveCommand(ctx, s.Binding, command, plan)
				if err != nil || original.Outcome != identity.CommitOutcomeInProgress {
					t.Fatal(err)
				}
				before := siteRetrySnapshot(t, ctx, pool, raw, true)
				retry, err := exec.Execute(ctx, command)
				if err != nil || retry.Outcome != original.Outcome || retry.RetryAfter <= 0 || retry.RetryAfter > original.RetryAfter {
					t.Fatal("busy original receipt", err)
				}
				original.RetryAfter, retry.RetryAfter = 0, 0
				if !reflect.DeepEqual(original, retry) || siteRetrySnapshot(t, ctx, pool, raw, true) != before {
					t.Fatal("busy retry changed original custody")
				}
				assertSecretFingerprintConflict(t, ctx, exec, rotation, command)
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
				if originalErr == nil || original.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("stale publisher rotated credential", originalErr)
				}
				before := siteRetrySnapshot(t, ctx, pool, raw, true)
				retry, retryErr := exec.Execute(ctx, command)
				if !reflect.DeepEqual(original, retry) || reflect.TypeOf(originalErr) != reflect.TypeOf(retryErr) || siteRetrySnapshot(t, ctx, pool, raw, true) != before {
					t.Fatal("negative original receipt lost", retryErr)
				}
				assertSecretFingerprintConflict(t, ctx, exec, rotation, command)
				assertConfigurationState(t, ctx, pool, raw, "1", true, 0)
				return
			}
			flow := captchaFlowFixture()
			flow.Tenant = string(cfg.TenantID)
			oldIssuer, oldRepo, oldCapture := secretNativeIssuer(t, pool, rotation, key, oldConfig, flow, cc)
			nextIssuer, nextRepo, nextCapture := secretNativeIssuer(t, pool, rotation, key, nextConfig, flow, cc)
			if variant == "disabled-terminal" {
				dc := caller.Clone()
				dc.Request.Action = authorization.Action(identity.CaptchaSiteDisableOperation().OperationID)
				dp := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: siteFixturePolicy{caller: dc}}
				dcc := cc
				dcc.QueryPolicy, dcc.AdmissionPolicy = dp, dp
				disable, err := NewCaptchaSiteDisableExecutor(CaptchaSiteDisableExecutorConfig{Pool: pool, Authority: site, Audit: a, Lifecycle: o, Coordinator: dcc, Caller: dc, RetentionPolicyVersion: 1})
				if err != nil {
					t.Fatal(err)
				}
				did, _ := identity.NewCommandID()
				dcCommand, err := disable.Prepare(ctx, did)
				if err != nil {
					t.Fatal(err)
				}
				if r, err := disable.Execute(ctx, dcCommand); err != nil || r.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("disable on secret schema", err)
				}
				if r, err := exec.Execute(ctx, command); err == nil || r.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("secret rotation re-enabled disabled site")
				}
				configurationIssue(t, ctx, oldIssuer, flow, "disabled-old", risk.EvidenceDenied)
				configurationIssue(t, ctx, nextIssuer, flow, "disabled-next", risk.EvidenceDenied)
				if oldCalls.Load() != 0 || nextCalls.Load() != 0 {
					t.Fatal("disabled owner contacted provider")
				}
				assertConfigurationState(t, ctx, pool, raw, "2", false, 0)
				if _, err := pool.Raw().Exec(ctx, `UPDATE risk_store.captcha_site_authority SET enabled=true`); err == nil {
					t.Fatal("disabled state not terminal")
				}
				return
			}
			trusted, err := risk.NewFlowContext(flow)
			if err != nil {
				t.Fatal(err)
			}
			issueID, _ := identity.NewCommandID()
			intent, err := oldIssuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(issueID), Flow: trusted}, []byte("secret-before-rotation"))
			if err != nil {
				t.Fatal(err)
			}
			if err := oldCustody.ValidateVerifierIntent(intent); err != nil {
				t.Fatal("current opaque owner binding mismatch", err)
			}
			oldIssued, err := oldIssuer.Issue(ctx, intent, []byte("secret-before-rotation"))
			if err != nil || oldIssued.Outcome != risk.EvidenceCommitted {
				t.Fatalf("current real provider issuance failed: outcome=%d calls=%d submitted=%t error=%v", oldIssued.Outcome, oldCalls.Load(), oldCapture.prepared.Binding.KeyVersion != 0, err)
			}
			oldPrepared := oldCapture.prepared
			configurationIssue(t, ctx, nextIssuer, flow, "next-before-rotation", risk.EvidenceDenied)
			crossNext := nextConfig
			crossNext.Executor = oldCapture
			crossed, err := risk.NewCaptchaEvidenceIssuer(crossNext)
			if err != nil {
				t.Fatal(err)
			}
			configurationIssue(t, ctx, crossed, flow, "crossed-next-current", risk.EvidenceDenied)
			if oldCalls.Load() != 1 || nextCalls.Load() != 0 {
				t.Fatal("noncurrent/crossed provider contacted before IO gate")
			}
			var retained int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.captcha_replay_aliases`).Scan(&retained); err != nil || retained < 1 {
				t.Fatal("prior replay owner missing", err)
			}
			result, executeErr := exec.Execute(ctx, command)
			if variant != "happy-denials-replay" {
				if executeErr == nil || result.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("required effect failure selected new secret")
				}
				assertConfigurationState(t, ctx, pool, raw, "1", true, 0)
				configurationIssue(t, ctx, nextIssuer, flow, "failed-next", risk.EvidenceDenied)
				configurationIssue(t, ctx, oldIssuer, flow, "retained-old-after-rollback", risk.EvidenceCommitted)
				if nextCalls.Load() != 0 || oldCalls.Load() != 2 {
					t.Fatal("rollback changed active credential")
				}
				return
			}
			if executeErr != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("atomic native provider credential switch", executeErr)
			}
			assertConfigurationState(t, ctx, pool, raw, "2", true, 1)
			var payload []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, raw).Scan(&payload); err != nil {
				t.Fatal(err)
			}
			event, err := identity.ParseLifecycleEnvelopeV1(payload)
			if err != nil || event.Record().Schema != identity.LifecycleCaptchaSecretRotatedV1 || event.Record().SecretRotated.BeforeVersion != 1 || event.Record().AggregateVersion != 2 || event.Record().CommandID != id {
				t.Fatal("actual secret lifecycle projection", err)
			}
			before := siteRetrySnapshot(t, ctx, pool, raw, true)
			if retry, err := exec.Execute(ctx, command); err != nil || retry.Outcome != identity.CommitOutcomeCommitted || siteRetrySnapshot(t, ctx, pool, raw, true) != before {
				t.Fatal("positive retry duplicated credential/effects", err)
			}
			assertSecretFingerprintConflict(t, ctx, exec, rotation, command)
			foreign, _ := command.Feature()
			foreign.Binding.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
			foreignCommand, err := identity.NewFeatureCommand(foreign)
			if err != nil {
				t.Fatal(err)
			}
			if r, err := exec.Execute(ctx, foreignCommand); err == nil || r.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("foreign site selected provider secret")
			}
			configurationIssue(t, ctx, oldIssuer, flow, "old-after-rotation", risk.EvidenceDenied)
			crossOld := oldConfig
			crossOld.Executor = nextCapture
			crossed, err = risk.NewCaptchaEvidenceIssuer(crossOld)
			if err != nil {
				t.Fatal(err)
			}
			configurationIssue(t, ctx, crossed, flow, "crossed-old-next", risk.EvidenceDenied)
			if oldCalls.Load() != 1 || nextCalls.Load() != 0 {
				t.Fatal("old/crossed provider contacted after secret switch")
			}
			oldIssue, err := oldCustody.RestoreCaptchaIssue(oldPrepared)
			if err != nil {
				t.Fatal(err)
			}
			oldRecord, err := oldIssue.Materialize(oldIssued.Evidence.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			assertSiteProofDenied(t, ctx, pool, oldRepo, oldConfig, oldIssue, oldRecord)
			if _, err := nextCustody.RestoreCaptchaIssue(oldPrepared); err == nil {
				t.Fatal("old secret proof restored under next credential")
			}
			issued := configurationIssue(t, ctx, nextIssuer, flow, "secret-after-rotation", risk.EvidenceCommitted)
			if nextCalls.Load() != 1 {
				t.Fatal("next actual provider was not selected exactly once")
			}
			nextIssue, err := nextCustody.RestoreCaptchaIssue(nextCapture.prepared)
			if err != nil {
				t.Fatal(err)
			}
			nextRecord, err := nextIssue.Materialize(issued.Evidence.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			testNativeCaptchaUse(t, ctx, pool, nextRepo, nextConfig, nextIssue, nextRecord, "native-domain-success")
			configurationIssue(t, ctx, nextIssuer, flow, "secret-before-rotation", risk.EvidenceDenied)
			var aliases, versions int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM risk_store.captcha_replay_aliases),(SELECT count(*) FROM risk_store.captcha_replay_scope_keys WHERE key_version=1)`).Scan(&aliases, &versions); err != nil || aliases < retained || versions != 1 {
				t.Fatal("credential reload discarded referenced replay tombstone/key custody", err)
			}
		})
	}
}

func secretNativeIssuer(t *testing.T, pool *database.Pool, rotation *CaptchaSiteSecretRotation, key risk.EvidenceKey, profile risk.CaptchaEvidenceIssuerConfig, flow risk.FlowContextInput, cc kernel.CoordinatorConfig) (risk.CaptchaEvidenceIssuer, *Repository, *captchaSubmissionCapture) {
	t.Helper()
	custody, err := risk.NewCaptchaEvidenceCustody(profile)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := NewRepository(Config{Schema: rotation.site.config.Schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true, CaptchaSiteSecretRotation: rotation})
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
	issuer, err := risk.NewCaptchaEvidenceIssuer(profile)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, repo, capture
}
func assertSecretFingerprintConflict(t *testing.T, ctx context.Context, exec *CaptchaSiteSecretRotateExecutor, rotation *CaptchaSiteSecretRotation, original identity.Command) {
	t.Helper()
	s, _ := original.Feature()
	changed, err := rotation.PrepareRotation(s.Binding, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = exec.Execute(ctx, changed)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) {
		t.Fatal("changed original event escaped fingerprint fence", err)
	}
}

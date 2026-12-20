//go:build integration

package postgres

import (
	"bytes"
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
	"github.com/faustbrian/go-identity/risk/captcha/hcaptcha"
	migrations "github.com/faustbrian/go-migrations/v3"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const hcaptchaSecretEndpoint = "https://api.hcaptcha.com/siteverify"

type hcaptchaSecretTransport struct {
	target *url.URL
	next   http.RoundTripper
}

func (s hcaptchaSecretTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != hcaptchaSecretEndpoint {
		return nil, errors.New("unexpected provider fixture endpoint")
	}
	copy := r.Clone(r.Context())
	copy.URL.Scheme, copy.URL.Host, copy.Host = s.target.Scheme, s.target.Host, s.target.Host
	response, err := s.next.RoundTrip(copy)
	if response != nil {
		response.Request = r
	}
	return response, err
}

func hcaptchaSecretProvider(t *testing.T, profile risk.CaptchaSecretVerifierProfile, key risk.EvidenceKey, credential string) (risk.CaptchaSecretVerifier, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.ParseForm() != nil || len(r.PostForm) != 3 || r.PostForm.Get("secret") != credential || r.PostForm.Get("response") == "" || r.PostForm.Get("sitekey") != profile.Site || r.PostForm.Has("idempotency_key") || r.PostForm.Has("action") {
			t.Error("actual hCaptcha credential/site/no-idempotency profile changed")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "challenge_ts": time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano), "hostname": profile.Hostnames[0], "credit": false, "error-codes": []string{}})
	}))
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := httpclient.New(httpclient.Config{Transport: hcaptchaSecretTransport{target, server.Client().Transport}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.Close() })
	client, err := hcaptcha.New(hcaptcha.Config{Secret: []byte(credential), Endpoint: profile.Endpoint, UserAgent: profile.UserAgent, ResponseBytes: profile.ResponseBytes,
		Profile: captcha.Config{Provider: profile.Provider, API: profile.API, Version: profile.Version, Tier: profile.Tier, APIProfile: profile.APIProfile, SiteKey: profile.Site, ConfigurationVersion: profile.ConfigurationVersion,
			Hostnames: profile.Hostnames, ExpectedAction: profile.ExpectedAction, ExpectedCData: captcha.OptionalString{Available: profile.ExpectedCData.Available, Value: profile.ExpectedCData.Value},
			MaxTokenBytes: profile.MaxTokenBytes, MaxConcurrent: profile.MaxConcurrent, Timeout: profile.Timeout, Lifetime: profile.Lifetime, ChallengeMaxAge: profile.ChallengeMaxAge}}, transport, clock.System{})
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
		t.Fatal("actual HCaptcha owner binding", err)
	}
	return bound, calls
}

func TestHCaptchaProviderSecretRotationNative(t *testing.T) {
	for _, variant := range []string{"current-next-denial-replay", "audit-rollback", "outbox-rollback"} {
		t.Run(variant, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			_, key, profile, currentConfig, nextConfig := secretNativeConfiguration(t)
			siteConfig := siteAuthorityConfig()
			siteConfig.Provider, siteConfig.APIProfile, siteConfig.ConfigurationVersion, siteConfig.PolicyVersion = "hcaptcha", "siteverify/publisher_pro", "fixture-v1", 3
			site, err := NewCaptchaSiteAuthority(siteConfig)
			if err != nil {
				t.Fatal(err)
			}
			replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x43}, 32))
			if err != nil {
				t.Fatal(err)
			}
			replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: secretNativePolicy(t), Provider: siteConfig.Provider, Site: siteConfig.Site, APIProfile: siteConfig.APIProfile, ConfigurationVersion: siteConfig.ConfigurationVersion, MaxTokenBytes: 2048, Keys: []risk.CaptchaReplayKey{replayKey}})
			if err != nil {
				t.Fatal(err)
			}
			profile.Provider, profile.APIProfile, profile.API, profile.Version, profile.Tier = "hcaptcha", "siteverify/publisher_pro", "siteverify", "2026-08-11", "publisher_pro"
			profile.Endpoint, profile.ExpectedAction, profile.ChallengeMaxAge = hcaptchaSecretEndpoint, "", 2*time.Minute
			profile.ExpectedCData = risk.CaptchaString{}
			currentBound, currentCalls := hcaptchaSecretProvider(t, profile, key, "synthetic-current-hcaptcha-secret")
			nextBound, nextCalls := hcaptchaSecretProvider(t, profile, key, "synthetic-next-hcaptcha-secret")
			currentConfig.Replay, currentConfig.API, currentConfig.Version, currentConfig.Tier = replay, profile.API, profile.Version, profile.Tier
			currentConfig.Capabilities.Score, currentConfig.Capabilities.Action = false, false
			currentConfig.ExpectedAction, currentConfig.ChallengeMaxAge, currentConfig.SecretVerifier = profile.ExpectedAction, profile.ChallengeMaxAge, currentBound
			nextConfig = currentConfig
			nextConfig.SecretVerifier = nextBound
			currentCustody, err := risk.NewCaptchaEvidenceCustody(currentConfig)
			if err != nil {
				t.Fatal(err)
			}
			nextCustody, err := risk.NewCaptchaEvidenceCustody(nextConfig)
			if err != nil {
				t.Fatal(err)
			}
			rotation, err := NewCaptchaSiteSecretRotation(CaptchaSiteSecretRotationConfig{Authority: site, Current: currentCustody, Next: nextCustody, EvidenceKeys: []risk.EvidenceKey{key}})
			if err != nil {
				t.Fatal(err)
			}
			pool, cfg := siteFixtureWithProvisioning(t, ctx, true, []migrations.Source{CaptchaSiteConfigurationMigrationSource{Schema: site.config.Schema, Version: 60}, CaptchaSiteSecretMigrationSource{Schema: site.config.Schema, Version: 70}, CaptchaSiteSecretProvisioningSource{Rotation: rotation, Version: 71}})
			caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, Tenant: authorization.TenantID(cfg.TenantID), Action: authorization.Action(identity.CaptchaSiteSecretRotateOperation().OperationID), Resource: authorization.Resource{Type: kernel.CaptchaSiteResource, ID: authorization.ResourceID(cfg.SiteID)}}}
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
			policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: siteFixturePolicy{caller: caller}}
			cc := kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: policy, AdmissionPolicy: policy}
			audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
			if err != nil {
				t.Fatal(err)
			}
			outbox, err := identityoutbox.NewContributor()
			if err != nil {
				t.Fatal(err)
			}
			var audits kernel.AuditContributor = audit
			var lifecycle kernel.LifecycleContributor = outbox
			if variant == "audit-rollback" {
				audits = captchaProductionAuditFailure{audit}
			}
			if variant == "outbox-rollback" {
				lifecycle = secretOutboxFailure{outbox}
			}
			executor, err := NewCaptchaSiteSecretRotateExecutor(CaptchaSiteSecretRotateExecutorConfig{Pool: pool, Rotation: rotation, Audit: audits, Lifecycle: lifecycle, Coordinator: cc, Caller: caller, RetentionPolicyVersion: 1})
			if err != nil {
				t.Fatal(err)
			}
			flow := captchaFlowFixture()
			flow.Tenant = string(cfg.TenantID)
			currentIssuer, currentRepo, currentCapture := secretNativeIssuer(t, pool, rotation, key, currentConfig, flow, cc)
			nextIssuer, nextRepo, nextCapture := secretNativeIssuer(t, pool, rotation, key, nextConfig, flow, cc)
			current := configurationIssue(t, ctx, currentIssuer, flow, "hcaptcha-before", risk.EvidenceCommitted)
			configurationIssue(t, ctx, nextIssuer, flow, "future-before", risk.EvidenceDenied)
			crossed := nextConfig
			crossed.Executor = currentCapture
			crossedIssuer, err := risk.NewCaptchaEvidenceIssuer(crossed)
			if err != nil {
				t.Fatal(err)
			}
			configurationIssue(t, ctx, crossedIssuer, flow, "crossed-next-current", risk.EvidenceDenied)
			if variant == "current-next-denial-replay" {
				changedProfile := profile
				changedProfile.Hostnames = []string{"other.example.com"}
				changedBound, changedCalls := hcaptchaSecretProvider(t, changedProfile, key, "synthetic-current-hcaptcha-secret")
				changedConfig := currentConfig
				changedConfig.Hostnames = changedProfile.Hostnames
				changedConfig.SecretVerifier, changedConfig.Executor = changedBound, currentCapture
				changedIssuer, err := risk.NewCaptchaEvidenceIssuer(changedConfig)
				if err != nil {
					t.Fatal(err)
				}
				configurationIssue(t, ctx, changedIssuer, flow, "crossed-host-current", risk.EvidenceDenied)
				if changedCalls.Load() != 0 {
					t.Fatal("foreign immutable hostname binding called provider")
				}
			}
			if currentCalls.Load() != 1 || nextCalls.Load() != 0 {
				t.Fatal("future/crossed HCaptcha called before native admission")
			}
			oldPrepared := currentCapture.prepared
			var retained int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.captcha_replay_aliases`).Scan(&retained); err != nil || retained < 1 {
				t.Fatal("original replay owner missing", err)
			}
			id, _ := identity.NewCommandID()
			command, err := executor.Prepare(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := base64.RawURLEncoding.DecodeString(string(id))
			result, executeErr := executor.Execute(ctx, command)
			if variant != "current-next-denial-replay" {
				if executeErr == nil || result.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("required real effect failure changed current credential")
				}
				assertConfigurationState(t, ctx, pool, raw, "1", true, 0)
				configurationIssue(t, ctx, nextIssuer, flow, "rollback-next", risk.EvidenceDenied)
				configurationIssue(t, ctx, currentIssuer, flow, "rollback-current", risk.EvidenceCommitted)
				if nextCalls.Load() != 0 || currentCalls.Load() != 2 {
					t.Fatal("rollback lost actual credential selection")
				}
				return
			}
			if executeErr != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("atomic native HCaptcha credential selection", executeErr)
			}
			assertConfigurationState(t, ctx, pool, raw, "2", true, 1)
			var wire []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, raw).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			event, err := identity.ParseLifecycleEnvelopeV1(wire)
			if err != nil || event.Record().Schema != identity.LifecycleCaptchaSecretRotatedV1 || event.Record().SecretRotated.BeforeVersion != 1 || event.Record().CommandID != id {
				t.Fatal("same original canonical secret event", err)
			}
			before := siteRetrySnapshot(t, ctx, pool, raw, true)
			if retry, err := executor.Execute(ctx, command); err != nil || !reflect.DeepEqual(retry, result) || siteRetrySnapshot(t, ctx, pool, raw, true) != before {
				t.Fatal("original retry replaced result or repeated effects", err)
			}
			assertSecretFingerprintConflict(t, ctx, executor, rotation, command)
			configurationIssue(t, ctx, currentIssuer, flow, "old-after", risk.EvidenceDenied)
			crossed = currentConfig
			crossed.Executor = nextCapture
			crossedIssuer, err = risk.NewCaptchaEvidenceIssuer(crossed)
			if err != nil {
				t.Fatal(err)
			}
			configurationIssue(t, ctx, crossedIssuer, flow, "crossed-current-next", risk.EvidenceDenied)
			if currentCalls.Load() != 1 || nextCalls.Load() != 0 {
				t.Fatal("old/crossed HCaptcha called after credential switch")
			}
			oldIssue, err := currentCustody.RestoreCaptchaIssue(oldPrepared)
			if err != nil {
				t.Fatal(err)
			}
			oldRecord, err := oldIssue.Materialize(current.Evidence.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			assertSiteProofDenied(t, ctx, pool, currentRepo, currentConfig, oldIssue, oldRecord)
			if _, err := nextCustody.RestoreCaptchaIssue(oldPrepared); err == nil {
				t.Fatal("old credential proof restored under next HCaptcha owner")
			}
			issued := configurationIssue(t, ctx, nextIssuer, flow, "hcaptcha-after", risk.EvidenceCommitted)
			nextIssue, err := nextCustody.RestoreCaptchaIssue(nextCapture.prepared)
			if err != nil {
				t.Fatal(err)
			}
			nextRecord, err := nextIssue.Materialize(issued.Evidence.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			testNativeCaptchaUse(t, ctx, pool, nextRepo, nextConfig, nextIssue, nextRecord, "native-domain-success")
			if nextCalls.Load() != 1 {
				t.Fatal("matching next credential did not verify exactly once")
			}
			var issuedBefore int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.captcha_issued_evidence`).Scan(&issuedBefore); err != nil {
				t.Fatal(err)
			}
			configurationIssue(t, ctx, nextIssuer, flow, "hcaptcha-before", risk.EvidenceDenied)
			originalCommand, _ := base64.RawURLEncoding.DecodeString(string(oldPrepared.Binding.CommandID))
			var originalAliases, versions, issuedAfter int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM risk_store.captcha_replay_aliases WHERE command_id=$1),(SELECT count(*) FROM risk_store.captcha_replay_scope_keys WHERE key_version=1),(SELECT count(*) FROM risk_store.captcha_issued_evidence)`, originalCommand).Scan(&originalAliases, &versions, &issuedAfter); err != nil || originalAliases != retained || versions != 1 || issuedBefore != issuedAfter {
				t.Fatal("rotation lost original replay custody or issued twice for one token", err)
			}
		})
	}
}

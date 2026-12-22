package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-clock"
	httpclient "github.com/faustbrian/go-http-client/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	password "github.com/faustbrian/go-password/v2"
)

type hibpPolicyTransport struct {
	calls atomic.Int32
	mu    sync.Mutex
	hook  func() error
}

func (s *hibpPolicyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.calls.Add(1)
	s.mu.Lock()
	hook := s.hook
	s.mu.Unlock()
	if hook != nil {
		if err := hook(); err != nil {
			return nil, err
		}
	}
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("00000000000000000000000000000000000:0\n")), Request: r}, nil
}

//glippy:ignore unused-identifier -- used by the integration-tagged tests, which lint does not build.
func (s *hibpPolicyTransport) setHook(hook func() error) {
	s.mu.Lock()
	s.hook = hook
	s.mu.Unlock()
}

type hibpPolicyAudit struct{}

func (hibpPolicyAudit) Append(_ context.Context, r audit.Record) (audit.AppendResult, error) {
	return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
}

func (hibpPolicyAudit) AppendBatch(_ context.Context, records []audit.Record) (audit.BatchResult, error) {
	var result audit.BatchResult
	for _, r := range records {
		result.Results = append(result.Results, audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted})
	}
	return result, nil
}

func hibpCurrentPolicyConfig(t *testing.T) (HIBPCurrentPolicyProviderConfig, *hibpPolicyTransport) {
	t.Helper()
	transport := &hibpPolicyTransport{}
	borrowed, err := httpclient.New(httpclient.Config{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = borrowed.Close() })
	checker, err := hibp.New(hibp.Config{UserAgent: "selected-native-hibp-test", AddPadding: true, CacheEntries: 100, CacheTTL: 24 * time.Hour, ResponseBytes: 1 << 20, MaxBreachCount: 1000000000, OutboundConcurrency: 8, Timeout: time.Second, PolicyVersion: "configured-v1", MaxWaiters: 16, MaxCandidateBytes: 128, CacheBytes: 1 << 20}, borrowed, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	client := checker.(*hibp.Client)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := client.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	configuration := hibpConfigurationConfig(t)
	configuration.Current = client.ConfigurationBinding()
	configuration.Next = hibpConcreteBinding(t, "configured-v2", 64)
	configAuthority, err := NewHIBPConfigurationChangeAuthority(configuration)
	if err != nil {
		t.Fatal(err)
	}
	policyConfig := hibpCurrentRiskConfig(t)
	policyAuthority, err := NewRiskPolicyChangeAuthority(policyConfig)
	if err != nil {
		t.Fatal(err)
	}
	// These isolated metadata owners exercise construction and pure selection only.
	// Genuine public executor/primary custody is tested by the PG consumer witness.
	return HIBPCurrentPolicyProviderConfig{Client: client, Observation: hibp.ObservationConfig{AuditTimeout: time.Second, Delivery: audit.RecorderConfig{Sink: hibpPolicyAudit{}, Mode: audit.DeliveryFailClosed}}, Configuration: &HIBPConfigurationChangeExecutor{authority: configAuthority, coordinator: &kernel.Coordinator{}}, Policy: &RiskPolicyChangeExecutor{authority: policyAuthority, coordinator: &kernel.Coordinator{}}}, transport
}

func hibpCurrentRiskConfig(t *testing.T) RiskPolicyChangeConfig {
	t.Helper()
	cfg := policyChangeConfig(t)
	pc := risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, HIBP: risk.HIBPPolicy{CacheTTL: 24 * time.Hour, Operations: []risk.Action{"identity.password.signup"}}}
	for _, action := range []risk.Action{"identity.password.signin", "identity.password.change", "identity.admin.user-ban", "identity.session.get"} {
		admission, err := cfg.Current.Admit(action)
		if err != nil {
			t.Fatal(err)
		}
		pc.Profiles = append(pc.Profiles, admission.Profile)
	}
	var err error
	cfg.Current, err = risk.NewPolicy(pc)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Next, err = cfg.Current.TightenAuthenticationLimit(9)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func hibpPolicySnapshots(c HIBPCurrentPolicyProviderConfig) (HIBPCurrentConfiguration, RiskCurrentPolicy) {
	h, r := c.Configuration.authority.config, c.Policy.authority.config
	return HIBPCurrentConfiguration{owner: c.Configuration, binding: h.Current, version: 1, generation: h.ConfigurationGeneration, authorityVersion: 7, globalVersion: 1, tenantVersion: 1}, RiskCurrentPolicy{tenant: r.TenantID, policyID: r.RiskPolicyID, binding: r.Current.Binding(), revision: 1, generation: r.Generation, authorityVersion: 9, keyReference: r.DigestKeyReference, keyGeneration: r.DigestKeyGeneration}
}

func TestHIBPCurrentPolicyBindsActualNativeDefinitionsWithoutIO(t *testing.T) {
	c, transport := hibpCurrentPolicyConfig(t)
	p, err := NewHIBPCurrentPolicyProvider(c)
	if err != nil || transport.calls.Load() != 0 {
		t.Fatal("actual borrowed composition failed or performed IO", err)
	}
	h, r := hibpPolicySnapshots(c)
	if index, err := p.selectCurrent(h, r); err != nil || index != 0 {
		t.Fatal("actual predecessor definition denied", err)
	}
	r.binding = c.Policy.authority.config.Next.Binding()
	r.generation++
	r.revision++
	if index, err := p.selectCurrent(h, r); err != nil || index != 1 {
		t.Fatal("actual immediate successor definition denied", err)
	}
	for _, edit := range []func(*RiskCurrentPolicy){
		func(s *RiskCurrentPolicy) { s.tenant = "BgYGBgYGBgYGBgYGBgYGBg" }, func(s *RiskCurrentPolicy) { s.policyID = "BgYGBgYGBgYGBgYGBgYGBg" }, func(s *RiskCurrentPolicy) { s.generation++ }, func(s *RiskCurrentPolicy) { s.keyGeneration++ }, func(s *RiskCurrentPolicy) { s.keyReference = "foreign-key" }, func(s *RiskCurrentPolicy) { s.authorityVersion = 0 }, func(s *RiskCurrentPolicy) { s.binding = c.Policy.authority.config.Current.Binding() },
	} {
		invalid := r
		edit(&invalid)
		if _, err := p.selectCurrent(h, invalid); err == nil {
			t.Fatal("foreign/stale risk or digest custody accepted")
		}
	}
	for _, edit := range []func(*HIBPCurrentConfiguration){func(s *HIBPCurrentConfiguration) { s.owner = &HIBPConfigurationChangeExecutor{} }, func(s *HIBPCurrentConfiguration) { s.generation++ }, func(s *HIBPCurrentConfiguration) { s.binding = c.Configuration.authority.config.Next }, func(s *HIBPCurrentConfiguration) { s.authorityVersion = 0 }, func(s *HIBPCurrentConfiguration) { s.globalVersion = 0 }, func(s *HIBPCurrentConfiguration) { s.tenantVersion = 0 }} {
		invalid := h
		edit(&invalid)
		if _, err := p.selectCurrent(invalid, r); err == nil {
			t.Fatal("foreign/stale concrete configuration accepted")
		}
	}
}

func TestHIBPCurrentPolicyRequiresOwnedCompositionAndRedacts(t *testing.T) {
	c, _ := hibpCurrentPolicyConfig(t)
	for _, edit := range []func(*HIBPCurrentPolicyProviderConfig){func(c *HIBPCurrentPolicyProviderConfig) { c.Client = nil }, func(c *HIBPCurrentPolicyProviderConfig) { c.Configuration = nil }, func(c *HIBPCurrentPolicyProviderConfig) { c.Policy = nil }, func(c *HIBPCurrentPolicyProviderConfig) { c.Policy = &RiskPolicyChangeExecutor{} }, func(c *HIBPCurrentPolicyProviderConfig) { c.Observation = hibp.ObservationConfig{} }} {
		invalid := c
		edit(&invalid)
		if p, err := NewHIBPCurrentPolicyProvider(invalid); err == nil || p != nil {
			t.Fatal("incomplete composition admitted")
		}
	}
	p, err := NewHIBPCurrentPolicyProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{c, p, HIBPCurrentPolicyProvider{}} {
		if !strings.Contains(strings.ToLower(fmt.Sprintf("%#v", value)), "redacted") {
			t.Fatal("native composition leaked through formatting")
		}
		if _, err := json.Marshal(value); !errors.Is(err, risk.ErrSensitiveSerialization) {
			t.Fatal("native composition serialized", err)
		}
	}
	var zero *HIBPCurrentPolicyProvider
	//glippy:ignore nil-flow -- this test proves a nil provider is rejected.
	if s, err := zero.Assess(t.Context(), hibp.CheckRequest{}); err == nil || s.State != 0 {
		t.Fatal("zero provider admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Assess(ctx, hibp.CheckRequest{TenantID: c.Policy.authority.config.TenantID}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
}

func TestHIBPCurrentPolicyLeafNormalizersPreserveOriginalProviderAge(t *testing.T) {
	c, transport := hibpCurrentPolicyConfig(t)
	p, err := NewHIBPCurrentPolicyProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := password.NewSecret([]byte("synthetic-native-policy-candidate"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(candidate.Destroy)
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	r := hibp.CheckRequest{OperationID: "identity.password.signup", TenantID: c.Policy.authority.config.TenantID, Action: "identity.password.signup", Purpose: "password-create", SubjectScope: "synthetic-subject", PolicyVersion: "configured-v1", ReplayID: id, Candidate: candidate, Attribution: &hibp.SecurityAttribution{CommandID: id, CorrelationID: id, Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, AttemptID: identity.PreAuthTransactionID(id), PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", PolicyVersion: 3}}
	first, err := p.providers[0].Assess(t.Context(), r)
	if err != nil || first.State != risk.SignalClean {
		t.Fatal("actual predecessor normalization failed", err)
	}
	r.Attribution.PolicyVersion = 4
	second, err := p.providers[1].Assess(t.Context(), r)
	if err != nil || second.State != risk.SignalClean {
		t.Fatal("actual successor normalization failed", err)
	}
	if transport.calls.Load() != 1 || first.ObservedAt != second.ObservedAt || first.ProviderValidUntil != second.ProviderValidUntil || second.ExpiresAt.After(first.ProviderValidUntil) {
		t.Fatal("policy selection renewed original cached observation or made another cache")
	}
}

package referencetest_test

import (
	"bytes"
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth/providers"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

// The real graph is deliberately uninitialized: these transport tests observe
// native liveness and unavailable readiness, not a successful database journey.
func composeSelectedReference(t testing.TB, origin string) (*reference.Server, reference.StoreSet) {
	t.Helper()
	pool, err := database.Connect(t.Context(), database.Config{
		DSN:           "host=127.0.0.1 port=1 user=postgres dbname=identity_test sslmode=disable search_path=public",
		StartupPolicy: database.StartupLazy,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	server, stores, _ := composeSelectedReferenceGraph(t, origin, pool, selectedReferenceConfiguration(t))
	return server, stores
}

func selectedReferenceConfiguration(t testing.TB) reference.StoreConfiguration {
	t.Helper()
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3,
		Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour},
		Profiles: []risk.Profile{
			{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	authorize := &unusedAuthorization{}
	return reference.StoreConfiguration{
		DurableAdmission:  &reference.DurableAdmissionConfiguration{Schema: "fixture_risk", Namespace: "fixture", Policy: policy, Keys: []risk.CounterDigestKey{key}, ReplayKey: bytes.Repeat([]byte{10}, 32), Tenants: []string{"tenant"}, MaximumRecords: 1000, Timeout: time.Second},
		HTTPRate:          &reference.HTTPRateConfiguration{Namespace: "fixture-http", IdentifierKey: [32]byte{1}, MaximumDuration: time.Second, Timeout: time.Second, LockTimeout: time.Second, RollbackTimeout: time.Second},
		ProviderDiscovery: &reference.ProviderDiscoveryConfiguration{Catalog: providers.CatalogConfig{CursorKey: bytes.Repeat([]byte{11}, 32)}, Authorize: authorize, RateNamespace: "fixture-safe", EmergencyMaximumKeys: 128, MaximumDuration: time.Second, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { panic("unexpected probe rate callback") }},
	}
}

// Both consumers retain this same public graph composition. The caller owns its
// pool, selected migration policy and initialization; the HTTPS fixture does not.
func composeSelectedReferenceGraph(t testing.TB, origin string, pool *database.Pool, config reference.StoreConfiguration) (*reference.Server, reference.StoreSet, reference.FeatureSet) {
	t.Helper()
	deps := reference.ReferenceDependencies{PostgreSQL: pool}
	stores, err := reference.ComposeStores(config, deps)
	if err != nil {
		t.Fatal("compose real stores", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := stores.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	address, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	policies := identity.PolicySet{Authorize: config.ProviderDiscovery.Authorize,
		AssessRisk: func(context.Context, identity.RiskPolicyInput) (identity.RiskPolicyDecision, error) {
			panic("unused probe policy")
		},
		MapClaims: func(context.Context, identity.ClaimsPolicyInput) (identity.ClaimsPolicyDecision, error) {
			panic("unused probe policy")
		},
		DecideRetention: func(context.Context, identity.RetentionPolicyInput) (identity.RetentionPolicyDecision, error) {
			panic("unused probe policy")
		},
		Redact: func(context.Context, identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			panic("unused probe policy")
		},
	}
	server, err := reference.NewServer(reference.ReferenceConfig{
		Profile: reference.PostgresOnly, Policies: policies,
		HTTP:      identityhttp.TransportPolicy{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 8192, MaximumURLBytes: 1024, MaximumBodyBytes: 1024, MaximumDecodedBytes: 1024, MaximumFields: 8, MaximumDepth: 4}, MaximumForwardedHops: 1, PublicHosts: []string{address.Hostname()}}, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Fixture probes", Version: "1"}},
		Migration: reference.MigrationPolicy{LockTimeout: time.Second, CommandRetention: time.Hour},
		Workers:   reference.WorkerPolicy{MaxConcurrency: 1, LeaseDuration: time.Minute, DrainTimeout: time.Second},
		Tenant:    reference.TenantPolicy{Resolver: unusedTenant{}},
	}, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	return server, stores, features
}

type unusedAuthorization struct{}

func (*unusedAuthorization) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	panic("probe invoked authorization")
}

type unusedTenant struct{}

func (unusedTenant) ResolveTenant(context.Context) (identity.TenantID, error) {
	panic("probe invoked tenant resolution")
}

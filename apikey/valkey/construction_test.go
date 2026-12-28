package apikeyvalkey

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// constructionCA returns a PEM trust anchor generated for this test only.
func constructionCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "construction test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func constructionSecret(t *testing.T, n int) Secret {
	t.Helper()
	secret, err := NewSecret(bytes.Repeat([]byte{'s'}, n))
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// constructionConfig is a structurally valid configuration; its endpoint is
// never dialled by these tests.
func constructionConfig(t *testing.T) Config {
	t.Helper()
	return Config{Profile: "positive-projection", Topology: "standalone", Endpoint: "rediss://localhost:6380", Username: "default", Password: constructionSecret(t, 32), NamespaceKey: constructionSecret(t, 32), TrustPEM: constructionCA(t), MaximumDuration: time.Second, CacheTimeout: 100 * time.Millisecond, MaximumConcurrent: 4, MaximumPayloadBytes: 65536}
}

func TestSecretBounds(t *testing.T) {
	for _, n := range []int{0, 31, 4097} {
		if secret, err := NewSecret(bytes.Repeat([]byte{'s'}, n)); !errors.Is(err, ErrInvalidInput) || secret.state != nil {
			t.Fatal("an out-of-bounds secret was admitted", n)
		}
	}
	for _, n := range []int{32, 4096} {
		if secret, err := NewSecret(bytes.Repeat([]byte{'s'}, n)); err != nil || len(secret.state.value) != n {
			t.Fatal("an in-bounds secret was refused", n, err)
		}
	}
}

func TestConfigValidateRefusesEachField(t *testing.T) {
	if err := constructionConfig(t).Validate(); err != nil {
		t.Fatal("a valid configuration was refused", err)
	}
	verifyOnlyModern := verifyOnlyConfiguration(t)
	for name, edit := range map[string]func(*Config){
		"modern legacy profile":  func(c *Config) { c.LegacyConfiguration = verifyOnlyModern },
		"profile":                func(c *Config) { c.Profile = "negative-projection" },
		"topology":               func(c *Config) { c.Topology = "cluster" },
		"empty username":         func(c *Config) { c.Username = "" },
		"long username":          func(c *Config) { c.Username = strings.Repeat("u", 129) },
		"space in username":      func(c *Config) { c.Username = "de fault" },
		"missing password":       func(c *Config) { c.Password = Secret{} },
		"missing namespace key":  func(c *Config) { c.NamespaceKey = Secret{} },
		"long namespace key":     func(c *Config) { c.NamespaceKey = constructionSecret(t, 33) },
		"short duration":         func(c *Config) { c.MaximumDuration = time.Millisecond - 1 },
		"long duration":          func(c *Config) { c.MaximumDuration = 5*time.Second + 1 },
		"long cache timeout":     func(c *Config) { c.MaximumDuration, c.CacheTimeout = 5*time.Second, time.Second+1 },
		"cache timeout too wide": func(c *Config) { c.CacheTimeout = c.MaximumDuration },
		"no concurrency":         func(c *Config) { c.MaximumConcurrent = 0 },
		"wide concurrency":       func(c *Config) { c.MaximumConcurrent = 129 },
		"small payload":          func(c *Config) { c.MaximumPayloadBytes = 1023 },
		"large payload":          func(c *Config) { c.MaximumPayloadBytes = 262145 },
		"no trust":               func(c *Config) { c.TrustPEM = nil },
		"oversized trust":        func(c *Config) { c.TrustPEM = make([]byte, 65537) },
		"unparsed trust":         func(c *Config) { c.TrustPEM = []byte("not a certificate") },
		"endpoint":               func(c *Config) { c.Endpoint = "redis://localhost:6380" },
	} {
		t.Run(name, func(t *testing.T) {
			c := constructionConfig(t)
			edit(&c)
			if err := c.Validate(); !errors.Is(err, ErrInvalidInput) {
				t.Fatal("an invalid configuration was admitted", err)
			}
		})
	}
}

// verifyOnlyConfiguration is a modern verify-only revision of another ID: not
// a legacy profile, and not a retained revision of the projected "automation".
func verifyOnlyConfiguration(t *testing.T) apikey.Configuration {
	t.Helper()
	configuration, err := apikey.NewConfiguration(apikey.ConfigurationSpec{
		ID: "legacy", Revision: 1, State: apikey.ConfigurationVerifyOnly,
		Issuer: "https://issuer.example", Environment: "test", Audience: "resource-api",
		PermissionReduction: apikey.PermissionReductionNarrow,
		MaximumLifetime:     90 * 24 * time.Hour, MaximumRead: time.Second,
		ClockUncertainty: time.Second, DecisionRaceBudget: time.Second,
		Quota: apikey.QuotaUnlimited, Cache: apikey.CacheDisabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	return configuration
}

// legacyConfiguration is a legacy SHA-256 verify-only profile with the given
// ID and the projection fixture's issuer, environment and audience, so only
// the ID decides whether it clashes.
func legacyConfiguration(t *testing.T, id string) apikey.Configuration {
	t.Helper()
	configuration, err := apikey.NewConfiguration(apikey.ConfigurationSpec{
		ID: id, Revision: 1, State: apikey.ConfigurationVerifyOnly, Algorithm: apikey.AlgorithmLegacySHA256V1,
		Issuer: "https://issuer.example", Environment: "test", Audience: "resource-api",
		PermissionReduction: apikey.PermissionReductionNarrow,
		MaximumLifetime:     90 * 24 * time.Hour, MaximumRead: time.Second,
		ClockUncertainty: time.Second, DecisionRaceBudget: time.Second,
		Quota: apikey.QuotaUnlimited, Cache: apikey.CacheDisabled,
	})
	if err != nil {
		t.Fatal("legacy fixture configuration is invalid", err)
	}
	return configuration
}

func TestAdmissionRefusesClosedAndUnconstructedCaches(t *testing.T) {
	cache, source, request := admissionFixture(t)
	cache.Close()
	if out, err := cache.VerifyAndConsume(context.Background(), request); !errors.Is(err, ErrUnavailable) || out.Result != nil {
		t.Fatal("a closed cache admitted a verification", err)
	}
	unconstructed := &Cache{state: &cacheState{}}
	if out, err := unconstructed.VerifyAndConsume(context.Background(), request); !errors.Is(err, ErrInvalidInput) || out.Result != nil {
		t.Fatal("a cache without a codec admitted a verification", err)
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	if len(source.attempts) != 0 {
		t.Fatal("a refused admission reached the native verifier", len(source.attempts))
	}
}

func TestRedactedTypesRefuseSerialization(t *testing.T) {
	config := constructionConfig(t)
	var cache Cache
	for name, value := range map[string]any{"secret": config.Password, "config": config, "cache": cache} {
		if rendered := fmt.Sprintf("%v %+v", value, value); !strings.Contains(rendered, "(redacted)") || strings.Contains(rendered, "ssss") {
			t.Fatal("a sensitive value was formatted", name)
		}
		if data, err := json.Marshal(value); err == nil || data != nil {
			t.Fatal("a sensitive value was JSON encoded", name)
		}
	}
	if data, err := config.Password.MarshalText(); !errors.Is(err, ErrInvalidInput) || data != nil {
		t.Fatal("a secret was text encoded", err)
	}
}

// fixedClock reports one instant, or panics when panics is set.
type fixedClock struct {
	now    time.Time
	panics bool
}

func (c fixedClock) Now() time.Time {
	if c.panics {
		panic("synthetic clock failure")
	}
	return c.now
}

func TestConstructionRefusesBeforeAnyIO(t *testing.T) {
	fixture, _, _ := admissionFixture(t)
	projection := fixture.state.projection
	config := constructionConfig(t)
	config.MaximumDuration, config.MaximumPayloadBytes = projection.MaximumDuration, projection.MaximumBytes
	var missing context.Context
	if cache, err := New(missing, config, projection); !errors.Is(err, ErrInvalidInput) || cache != nil {
		t.Fatal("New accepted a nil context", err)
	}
	if cache, err := NewOrganization(missing, config, projection, nil); !errors.Is(err, ErrInvalidInput) || cache != nil {
		t.Fatal("NewOrganization accepted a nil context", err)
	}
	if cache, err := New(context.Background(), config, apikey.PositiveProjectionConfig{}); !errors.Is(err, ErrInvalidInput) || cache != nil {
		t.Fatal("New accepted an invalid projection", err)
	}
	if cache, err := NewOrganization(context.Background(), config, projection, nil); !errors.Is(err, ErrInvalidInput) || cache != nil {
		t.Fatal("NewOrganization accepted a USER projection without an organization reader", err)
	}
	for name, tc := range map[string]struct {
		ctx   func() context.Context
		edit  func(*Config, *apikey.PositiveProjectionConfig)
		cause error
	}{
		"invalid config": {context.Background, func(c *Config, _ *apikey.PositiveProjectionConfig) { c.Username = "" }, ErrInvalidInput},
		"payload bound":  {context.Background, func(c *Config, _ *apikey.PositiveProjectionConfig) { c.MaximumPayloadBytes = 4096 }, ErrInvalidInput},
		"duration bound": {context.Background, func(c *Config, _ *apikey.PositiveProjectionConfig) { c.MaximumDuration = 2 * time.Second }, ErrInvalidInput},
		"legacy ID clash": {context.Background, func(c *Config, p *apikey.PositiveProjectionConfig) {
			c.LegacyConfiguration = legacyConfiguration(t, p.Configuration.Spec().ID)
		}, ErrInvalidInput},
		"zero clock": {context.Background, func(_ *Config, p *apikey.PositiveProjectionConfig) {
			p.Clock = fixedClock{}
		}, ErrInvalidInput},
		"retained revision": {context.Background, func(c *Config, _ *apikey.PositiveProjectionConfig) {
			c.RetainedConfiguration = verifyOnlyConfiguration(t)
		}, ErrInvalidInput},
		"clock past year 9999": {context.Background, func(_ *Config, p *apikey.PositiveProjectionConfig) {
			p.Clock = fixedClock{now: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}
		}, ErrInvalidInput},
		"panicking clock": {context.Background, func(_ *Config, p *apikey.PositiveProjectionConfig) {
			p.Clock = fixedClock{panics: true}
		}, ErrInvalidInput},
		"canceled": {func() context.Context {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		}, func(*Config, *apikey.PositiveProjectionConfig) {}, ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			c, p := config, projection
			tc.edit(&c, &p)
			codec, err := apikey.NewPositiveProjectionCodec(p)
			if err != nil {
				t.Fatal(err)
			}
			if cache, err := newCache(tc.ctx(), c, p, codec, false); !errors.Is(err, tc.cause) || cache != nil {
				t.Fatal("construction was not refused before dialling", err)
			}
		})
	}
}

func TestSourcePanicBeforeReturnIsAPossibleDebit(t *testing.T) {
	cache, source, request := admissionFixture(t)
	source.afterDispatch = func(context.Context) { panic("synthetic verifier failure") }
	out, err := cache.VerifyAndConsume(context.Background(), request)
	if !errors.Is(err, ErrUnavailable) || out.Result != nil || out.AttemptID != request.AttemptID || out.State != apikey.VerificationAttemptPossibleDebit || out.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("a verifier panic was not reported as a possible debit", out.State, out.Outcome, err)
	}
}

func TestPermissionMaintenanceValidatesBeforeDelegating(t *testing.T) {
	cache, _, _ := admissionFixture(t)
	if out, err := cache.ApplyPermissionReduction(context.Background(), apikey.PermissionReductionDecision{}); !errors.Is(err, ErrInvalidInput) || out.Record != nil {
		t.Fatal("an invalid permission reduction was delegated", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	query := apikey.PermissionReductionReconcileQuery{CommandID: id, TenantID: "tenant-a", Fingerprint: [32]byte{1}}
	// The fixture Store answers apikey.ErrInvalid, so that error proves the
	// valid same-tenant query reached it.
	if _, err := cache.ReconcilePermissionReduction(context.Background(), query); !errors.Is(err, apikey.ErrInvalid) || errors.Is(err, ErrInvalidInput) {
		t.Fatal("a valid reconcile query was not delegated to the native store", err)
	}
	query.TenantID = "tenant-b"
	if _, err := cache.ReconcilePermissionReduction(context.Background(), query); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a reconcile query for another tenant was delegated", err)
	}
	if _, err := cache.ReconcilePermissionReduction(context.Background(), apikey.PermissionReductionReconcileQuery{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a malformed reconcile query was delegated", err)
	}
}

package reference

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
)

func TestReferenceConfigValidationAcceptsTheSelectedGraphOffline(t *testing.T) {
	c, d, f := serverFixture(t)
	c.ProviderConfiguration = []ProviderConfig{{Name: "private-provider-marker", Issuer: "private-issuer-marker", SecretReference: "private-reference-marker"}}
	c.HTTP.Document.Title = "private-title-marker"
	// This fixture's policy and tenant callbacks panic if invoked. The pool is
	// lazy, with no reachable database; validation must leave it untouched.
	r := ValidateConfig(c, d, f)
	if !r.Valid || !r.ConstructionChecked || len(r.Failures) != 0 {
		t.Fatalf("valid config rejected: %v", r)
	}
	if f.state.features.ready || f.state.active != 0 || f.state.closed {
		t.Fatal("offline validation changed graph lifecycle")
	}
	if s, err := NewServer(c, d, f); err != nil || s == nil {
		t.Fatal("validation disagrees with NewServer", err)
	}
	assertRedactedConfigReport(t, r, "private-provider-marker", "private-issuer-marker", "private-reference-marker", "private-title-marker", "login.example")
}

func TestReferenceConfigValidationCollectsIndependentFailures(t *testing.T) {
	c, d, f := serverFixture(t)
	c.Profile = PostgresOnly
	d.PostgreSQL = nil
	c.Bootstrap.Enabled = true
	c.Migration = MigrationPolicy{ApplyOnStartup: true, LockTimeout: 6 * time.Minute}
	c.Workers = WorkerPolicy{LeaseDuration: time.Hour + time.Second}
	c.Tenant.Resolver = nil
	c.ProviderConfiguration = []ProviderConfig{{Name: "private-provider-marker", SecretReference: "private-reference-marker"}, {Name: "private-provider-marker"}}
	c.Policies.Redact = nil
	c.HTTP.Network.TenantHosts[0].TenantID = "private-tenant-marker"
	c.HTTP.Network.PublicHosts = []string{"private-host.example", "private-host.example"}

	want := []ConfigValidationCode{
		ConfigValidationGraph, ConfigValidationProfile, ConfigValidationBootstrap,
		ConfigValidationMigrationStartup, ConfigValidationMigrationLockTimeout,
		ConfigValidationCommandRetention, ConfigValidationWorkerConcurrency,
		ConfigValidationWorkerLease, ConfigValidationWorkerDrain,
		ConfigValidationTenantResolver, ConfigValidationProviders, ConfigValidationPolicySet,
		ConfigValidationTenantMapping, ConfigValidationNetwork,
	}
	slices.Sort(want)
	r := ValidateConfig(c, d, f)
	if r.Valid || r.ConstructionChecked || !reflect.DeepEqual(r.Failures, want) {
		t.Fatalf("independent failures: got %v, want %v", r, want)
	}
	assertRedactedConfigReport(t, r, "private-provider-marker", "private-reference-marker", "private-tenant-marker", "private-host.example")
	second := ValidateConfig(c, d, f)
	if !reflect.DeepEqual(r, second) {
		t.Fatal("repeated offline validation differed")
	}
	r.Failures[0] = "caller-mutation"
	if !reflect.DeepEqual(ValidateConfig(c, d, f), second) {
		t.Fatal("report retained caller mutation")
	}
	var invalid identity.InvalidInputError
	if server, err := NewServer(c, d, f); server != nil || !errors.As(err, &invalid) || invalid.Field != "reference_server" {
		t.Fatal("NewServer changed legacy input rejection", err)
	}
}

func TestReferenceConfigValidationChecksActualConstruction(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*ReferenceConfig)
	}{
		{"router rejects document", func(c *ReferenceConfig) { c.HTTP.Document.Title = "" }},
		{"unselected provider localization", func(c *ReferenceConfig) {
			c.ProviderDiscoveryLocalization = &oauthhttp.ProviderListLocalizationConfig{}
		}},
		{"router rejects CORS selection", func(c *ReferenceConfig) {
			c.HTTP.CORS = []identityhttp.CORSRoutePolicy{{Method: "GET", Path: "/unselected-private-marker"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, d, f := serverFixture(t)
			tc.mutate(&c)
			r := ValidateConfig(c, d, f)
			if r.Valid || !r.ConstructionChecked || !reflect.DeepEqual(r.Failures, []ConfigValidationCode{ConfigValidationConstruction}) {
				t.Fatalf("actual construction failure not reported: %v", r)
			}
			if s, err := NewServer(c, d, f); s != nil || err == nil {
				t.Fatal("validation disagrees with NewServer")
			}
			assertRedactedConfigReport(t, r, "/unselected-private-marker")
		})
	}
}

func TestReferenceConfigValidationRejectsUnboundGraph(t *testing.T) {
	c, d, f := serverFixture(t)
	c.Policies.Authorize = &serverNoCallPolicy{marker: 1}
	r := ValidateConfig(c, d, f)
	if r.Valid || r.ConstructionChecked || !reflect.DeepEqual(r.Failures, []ConfigValidationCode{ConfigValidationPolicySet}) {
		t.Fatalf("foreign policy was not rejected: %v", r)
	}
	c.Policies.Authorize = f.state.features.authorize
	r = ValidateConfig(c, d, FeatureSet{})
	if r.Valid || r.ConstructionChecked || !reflect.DeepEqual(r.Failures, []ConfigValidationCode{ConfigValidationGraph}) {
		t.Fatalf("missing graph was not rejected: %v", r)
	}
}

func assertRedactedConfigReport(t *testing.T, r ConfigValidationReport, markers ...string) {
	t.Helper()
	encoded, err := json.Marshal(r)
	if err != nil {
		t.Fatal("cannot serialize configuration validation report", err)
	}
	for _, output := range []string{string(encoded), fmt.Sprintf("%v", r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r)} {
		for _, marker := range markers {
			if strings.Contains(output, marker) {
				t.Fatal("configuration report exported input custody")
			}
		}
	}
}

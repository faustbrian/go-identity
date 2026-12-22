package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	clock "github.com/faustbrian/go-clock"
	httpclient "github.com/faustbrian/go-http-client/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk/hibp"
)

func hibpConcreteBinding(t *testing.T, version string, maxCandidate int) hibp.ConfigurationBinding {
	t.Helper()
	transport, err := httpclient.New(httpclient.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.Close() })
	checker, err := hibp.New(hibp.Config{UserAgent: "native-hibp-profile-fixture", AddPadding: true, CacheEntries: 100, CacheTTL: 24 * time.Hour, ResponseBytes: 1 << 20, MaxBreachCount: 1000000000, OutboundConcurrency: 8, Timeout: 10 * time.Second, PolicyVersion: version, MaxWaiters: 16, MaxCandidateBytes: maxCandidate, CacheBytes: 1 << 20}, transport, clock.System{})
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
	return client.ConfigurationBinding()
}

func TestHIBPConfigurationRuntimeRejectsImplicitExport(t *testing.T) {
	cfg := hibpConfigurationConfig(t)
	a, err := NewHIBPConfigurationChangeAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{cfg, a, HIBPConfigurationChangeExecutorConfig{Authority: a}, HIBPConfigurationChangeExecutor{}, HIBPCurrentConfiguration{}} {
		if text := fmt.Sprintf("%#v", value); !strings.Contains(strings.ToLower(text), "redacted") {
			t.Fatal("trusted HIBP owner exposed through formatting")
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("trusted HIBP runtime serialized as an apparent receipt")
		}
	}
}

func hibpConfigurationConfig(t *testing.T) HIBPConfigurationChangeConfig {
	t.Helper()
	return HIBPConfigurationChangeConfig{Profile: hibpCacheAuthorityConfig(), Current: hibpConcreteBinding(t, "configured-v1", 128), Next: hibpConcreteBinding(t, "configured-v2", 64), ConfigurationGeneration: 1}
}

func TestHIBPConfigurationNativeRequiresActualCurrentNextClients(t *testing.T) {
	cfg := hibpConfigurationConfig(t)
	if _, err := NewHIBPConfigurationChangeAuthority(cfg); err != nil {
		t.Fatal("actual bounded configuration change rejected", err)
	}
	for _, edit := range []func(*HIBPConfigurationChangeConfig){
		func(c *HIBPConfigurationChangeConfig) { c.Current = hibp.ConfigurationBinding{} },
		func(c *HIBPConfigurationChangeConfig) { c.Next = hibp.ConfigurationBinding{} },
		func(c *HIBPConfigurationChangeConfig) { c.Next = hibpConcreteBinding(t, "label-only", 128) },
		func(c *HIBPConfigurationChangeConfig) { c.Next = hibpConcreteBinding(t, "configured-v1", 64) },
		func(c *HIBPConfigurationChangeConfig) { c.Profile.ConfigurationVersion = "foreign-profile" },
		func(c *HIBPConfigurationChangeConfig) { c.ConfigurationGeneration = 0 },
		func(c *HIBPConfigurationChangeConfig) { c.ConfigurationGeneration = ^uint64(0) },
	} {
		invalid := cfg
		edit(&invalid)
		if _, err := NewHIBPConfigurationChangeAuthority(invalid); err == nil {
			t.Fatal("label-only, foreign or unbounded configuration selection admitted")
		}
	}
}

func TestHIBPConfigurationNativeRetainsExactOriginalIntent(t *testing.T) {
	a, err := NewHIBPConfigurationChangeAuthority(hibpConfigurationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	b := hibpCacheBinding()
	op := identity.HIBPConfigurationChangeOperation()
	b.OperationID = op.OperationID
	b.SchemaID = op.SchemaID
	b.SchemaVersion = op.SchemaVersion
	command, err := a.PrepareChange(b, 7, 9, hibpTestDirectory(b.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	s, event, epoch, before, err := a.decode(command)
	if err != nil || s.Binding != b || event == "" || string(event) == string(b.CommandID) || epoch != 9 || before != 7 || len(s.Fields) != 11 {
		t.Fatal("actual profile intent lost original custody", err)
	}
	for _, edit := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "BgYGBgYGBgYGBgYGBgYGBg" },
		func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "BgYGBgYGBgYGBgYGBgYGBg" },
		func(s *identity.FeatureCommandSpec) {
			s.Fields = append(s.Fields, textField("hibp.foreign", "unsupported"))
		},
		func(s *identity.FeatureCommandSpec) {
			for i := range s.Fields {
				if s.Fields[i].Name == "hibp.configuration-generation" {
					s.Fields[i].Value.Uint64++
				}
			}
		},
	} {
		changed := s
		changed.Fields = append([]identity.FeatureField(nil), s.Fields...)
		edit(&changed)
		v, err := identity.NewFeatureCommand(changed)
		if err != nil {
			continue
		}
		if _, _, _, _, err := a.decode(v); err == nil {
			t.Fatal("crossed original native intent accepted")
		}
	}
	for _, expected := range []uint64{0, ^uint64(0)} {
		if _, err := a.PrepareChange(b, expected, 9, hibpTestDirectory(b.TenantID)); err == nil {
			t.Fatal("invalid aggregate predecessor admitted")
		}
	}
	if _, err := a.PrepareChange(b, 7, 0, hibpTestDirectory(b.TenantID)); err == nil {
		t.Fatal("missing current actor epoch admitted")
	}
}

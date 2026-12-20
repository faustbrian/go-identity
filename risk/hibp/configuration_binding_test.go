package hibp

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestConfigurationBindingTracksActualImmutableClientSettings(t *testing.T) {
	client, wall := checkerFixture(t, func(http.ResponseWriter, *http.Request) { t.Error("configuration binding performed provider IO") })
	original := client.ConfigurationBinding()
	if !original.Valid() || original.Version() != client.config.PolicyVersion || original.MaxCandidateBytes() != client.config.MaxCandidateBytes || original.MaxWaiters() != client.config.MaxWaiters {
		t.Fatal("actual Client did not retain its immutable binding")
	}
	makeBinding := func(edit func(*Config)) ConfigurationBinding {
		cfg := client.config
		edit(&cfg)
		checker, err := New(cfg, client.http, wall)
		if err != nil {
			t.Fatal(err)
		}
		created := checker.(*Client)
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := created.Close(ctx); err != nil {
				t.Error(err)
			}
		})
		return created.ConfigurationBinding()
	}
	same := makeBinding(func(*Config) {})
	if same != original {
		t.Fatal("same concrete immutable settings have unstable identity")
	}
	label := makeBinding(func(c *Config) { c.PolicyVersion = "next-label-only" })
	if label.Version() == original.Version() || label.Digest() != original.Digest() {
		t.Fatal("a version label pretended to change actual settings")
	}
	for _, edit := range []func(*Config){
		func(c *Config) { c.UserAgent = "different-reviewed-agent" },
		func(c *Config) { c.AddPadding = !c.AddPadding },
		func(c *Config) { c.DisableCache = !c.DisableCache },
		func(c *Config) { c.CacheEntries++ },
		func(c *Config) { c.CacheTTL += time.Second },
		func(c *Config) { c.ResponseBytes++ },
		func(c *Config) { c.MaxBreachCount-- },
		func(c *Config) { c.OutboundConcurrency++ },
		func(c *Config) { c.Timeout += time.Second },
		func(c *Config) { c.MaxWaiters++ },
		func(c *Config) { c.MaxCandidateBytes++ },
		func(c *Config) { c.CacheBytes++ },
	} {
		if changed := makeBinding(edit); !changed.Valid() || changed.Digest() == original.Digest() {
			t.Fatal("actual configured behavior omitted from native custody binding")
		}
	}
	var zero *Client
	if zero.ConfigurationBinding().Valid() {
		t.Fatal("zero Client manufactured configuration identity")
	}
}

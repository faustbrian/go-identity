package sessionvalkey_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	cache "github.com/faustbrian/go-identity/session/valkey"
)

// Each configuration bound is accepted at its limit; the rejecting side of
// each is in TestConfigValidateAndNewRejectTheSameMalformedSelection.
func TestConfigValidateAcceptsEachLimit(t *testing.T) {
	base := structuralConfig(t)
	keys := make([]session.DigestKey, 4)
	for i := range keys {
		key, err := session.NewDigestKey(uint32(i+1), bytes.Repeat([]byte{byte(40 + i)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	endpoint := func(size int) string {
		prefix, suffix := "rediss://", ".invalid:6380"
		host := strings.Repeat("a", size-len(prefix)-len(suffix))
		return prefix + host + suffix
	}
	for name, change := range map[string]func(*cache.Config){
		"trust of 65536 bytes": func(c *cache.Config) {
			c.TrustPEM = append(bytes.Clone(c.TrustPEM), bytes.Repeat([]byte{'\n'}, 65536-len(c.TrustPEM))...)
		},
		"a 256-byte payload":        func(c *cache.Config) { c.MaximumPayloadBytes = 256 },
		"a five-second duration":    func(c *cache.Config) { c.MaximumDuration = 5 * time.Second },
		"a one-millisecond timeout": func(c *cache.Config) { c.CacheTimeout = time.Millisecond },
		"a one-second timeout":      func(c *cache.Config) { c.CacheTimeout = time.Second },
		"one concurrent operation":  func(c *cache.Config) { c.MaximumConcurrent = 1 },
		"128 concurrent operations": func(c *cache.Config) { c.MaximumConcurrent = 128 },
		"one scope":                 func(c *cache.Config) { c.MaximumScopes = 1 },
		"4096 scopes":               func(c *cache.Config) { c.MaximumScopes = 4096 },
		"four lookup keys":          func(c *cache.Config) { c.LookupKeys = keys },
		"the edge printable bytes":  func(c *cache.Config) { c.Username = "!~" },
		"a 2048-byte endpoint":      func(c *cache.Config) { c.Endpoint = endpoint(2048) },
		"port 1":                    func(c *cache.Config) { c.Endpoint = "rediss://unreachable.invalid:1" },
		"port 65535":                func(c *cache.Config) { c.Endpoint = "rediss://unreachable.invalid:65535" },
	} {
		config := base
		change(&config)
		if err := config.Validate(); err != nil {
			t.Fatal("a configuration at its limit was refused", name, err)
		}
	}
	for name, change := range map[string]func(*cache.Config){
		"a 2049-byte endpoint": func(c *cache.Config) { c.Endpoint = endpoint(2049) },
		"trust of 65537 bytes": func(c *cache.Config) {
			c.TrustPEM = append(bytes.Clone(c.TrustPEM), bytes.Repeat([]byte{'\n'}, 65537-len(c.TrustPEM))...)
		},
	} {
		config := base
		change(&config)
		if err := config.Validate(); !errors.Is(err, cache.ErrInvalidInput) {
			t.Fatal("a configuration past its limit was accepted", name, err)
		}
	}
	if _, err := cache.NewSecret(bytes.Repeat([]byte{1}, 4096)); err != nil {
		t.Fatal("a 4096-byte secret was refused", err)
	}
}

// New refuses each missing dependency on its own, before any IO.
func TestNewRefusesEachMissingDependency(t *testing.T) {
	config := structuralConfig(t)
	var missing context.Context
	for name, call := range map[string]func() (*cache.Cache, error){
		"context": func() (*cache.Cache, error) {
			return cache.New(missing, config, new(session.EncryptedCacheCodec), &clock{time.Now()})
		},
		"codec": func() (*cache.Cache, error) { return cache.New(context.Background(), config, nil, &clock{time.Now()}) },
		"clock": func() (*cache.Cache, error) {
			return cache.New(context.Background(), config, new(session.EncryptedCacheCodec), nil)
		},
	} {
		if got, err := call(); got != nil || !errors.Is(err, cache.ErrInvalidInput) {
			t.Fatal("New ran without a dependency", name, err)
		}
	}
}

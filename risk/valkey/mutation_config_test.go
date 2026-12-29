package valkey

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// Every configuration bound of the native transport accepts its limit and
// refuses one step past it, so a bound cannot loosen or tighten unnoticed.
func TestNativeTransportConfigurationBounds(t *testing.T) {
	clientTLS, _ := nativeTLSFixture(t)
	credential, err := newNativeCredential("default", []byte("fixture-password"))
	if err != nil {
		t.Fatal(err)
	}
	base := nativeTransportConfig{endpoint: "rediss://valkey.test:6379", tls: clientTLS, credential: credential, timeout: time.Second, poolSize: 2, topology: TopologyStandalone}
	shard := base
	shard.topology, shard.shardSlots, shard.shardCount = TopologyCluster, "0-16383", 1
	for name, tc := range map[string]struct {
		change func(*nativeTransportConfig)
		ok     bool
	}{
		"empty endpoint":      {func(c *nativeTransportConfig) { c.endpoint = "" }, false},
		"timeout at 100ms":    {func(c *nativeTransportConfig) { c.timeout = 100 * time.Millisecond }, true},
		"timeout under 100ms": {func(c *nativeTransportConfig) { c.timeout = 100*time.Millisecond - 1 }, false},
		"timeout at 10s":      {func(c *nativeTransportConfig) { c.timeout = 10 * time.Second }, true},
		"timeout past 10s":    {func(c *nativeTransportConfig) { c.timeout = 10*time.Second + 1 }, false},
		"pool of 1":           {func(c *nativeTransportConfig) { c.poolSize = 1 }, true},
		"pool of 0":           {func(c *nativeTransportConfig) { c.poolSize = 0 }, false},
		"pool of 200":         {func(c *nativeTransportConfig) { c.poolSize = 200 }, true},
		"pool of 201":         {func(c *nativeTransportConfig) { c.poolSize = 201 }, false},
		"one-byte password":   {func(c *nativeTransportConfig) { c.credential, _ = newNativeCredential("default", []byte("p")) }, true},
		"4096-byte password": {func(c *nativeTransportConfig) {
			c.credential, _ = newNativeCredential("default", []byte(strings.Repeat("p", 4096)))
		}, true},
		"unparsable endpoint": {func(c *nativeTransportConfig) { c.endpoint = "rediss://valkey.test:6379/%zz" }, false},
	} {
		c := base
		tc.change(&c)
		_, err := newNativeTransport(c)
		if tc.ok != (err == nil) || !tc.ok && !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("a configuration bound moved", name, len(c.endpoint), err)
		}
	}
	for name, tc := range map[string]struct {
		count int
		slots string
		ok    bool
	}{
		"one shard":               {1, "0-16383", true},
		"zero shards":             {0, "0-16383", false},
		"the maximum shard count": {clusterMaximumShards, "0-16383", true},
		"past the maximum count":  {clusterMaximumShards + 1, "0-16383", false},
		"slot text at 4096 bytes": {1, strings.Repeat("1", 4096), true},
		"slot text past 4096":     {1, strings.Repeat("1", 4097), false},
	} {
		c := shard
		c.shardCount, c.shardSlots = tc.count, tc.slots
		_, err := newNativeTransport(c)
		if tc.ok != (err == nil) {
			t.Fatal("a shard bound moved", name, err)
		}
	}
}

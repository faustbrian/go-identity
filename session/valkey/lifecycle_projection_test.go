package sessionvalkey

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

type lifecycleProjectionClock struct{}

func (lifecycleProjectionClock) Now() time.Time {
	panic("projection identity must not consult the clock")
}

// The constructor probes a server. These tests instead reproduce its frozen
// private state to exercise the local identity contract without network IO.
func lifecycleProjectionCache(t *testing.T) *Cache {
	t.Helper()
	key, err := NewSecret(bytes.Repeat([]byte{32}, 32))
	if err != nil {
		t.Fatal(err)
	}
	lifetime, stop := context.WithCancel(context.Background())
	c := &Cache{
		config: Config{Profile: "positive-cache", Topology: "standalone", Endpoint: "rediss://cache.example.invalid:6380", Namespace: "projection-tests", NamespaceKey: key, DeploymentEpoch: 7},
		codec:  new(session.EncryptedCacheCodec), clock: lifecycleProjectionClock{},
		tls: &tls.Config{MinVersion: tls.VersionTLS13}, address: "cache.example.invalid:6380",
		sem: make(chan struct{}, 1), lifetime: lifetime, stop: stop,
	}
	t.Cleanup(c.Close)
	return c
}

func projectionDigest(t *testing.T, c *Cache) [32]byte {
	t.Helper()
	digest, err := c.LifecycleProjectionDigest()
	if err != nil || digest == [32]byte{} {
		t.Fatal("live projection identity unavailable", err)
	}
	return digest
}

func TestLifecycleProjectionDigestStableFramedHMAC(t *testing.T) {
	first := lifecycleProjectionCache(t)
	second := lifecycleProjectionCache(t)
	got := projectionDigest(t, first)
	if got != projectionDigest(t, second) || got != projectionDigest(t, first) {
		t.Fatal("same projection changed identity across instances or calls")
	}
	// This fixed frame is independent of the production framing implementation:
	// domain, profile, topology, actual dial address, namespace, deployment epoch.
	frame, err := hex.DecodeString("000000000000002f6964656e746974792d73657373696f6e2d76616c6b65792d6c6966656379636c652d70726f6a656374696f6e2d7631000000000000000e706f7369746976652d6361636865000000000000000a7374616e64616c6f6e65000000000000001a63616368652e6578616d706c652e696e76616c69643a36333830000000000000001070726f6a656374696f6e2d7465737473000000000000000137")
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, bytes.Repeat([]byte{32}, 32))
	_, _ = mac.Write(frame)
	if !hmac.Equal(got[:], mac.Sum(nil)) {
		t.Fatal("projection identity does not match its versioned HMAC frame")
	}
}

func TestLifecycleProjectionDigestSeparatesConfiguredProjections(t *testing.T) {
	wantDifferent := projectionDigest(t, lifecycleProjectionCache(t))
	cases := map[string]func(*Cache){
		"actual-endpoint": func(c *Cache) { c.address = "other.example.invalid:6380" },
		"port":            func(c *Cache) { c.address = "cache.example.invalid:6381" },
		"namespace":       func(c *Cache) { c.config.Namespace = "other-projection" },
		"epoch":           func(c *Cache) { c.config.DeploymentEpoch++ },
		"namespace-key": func(c *Cache) {
			key, err := NewSecret(bytes.Repeat([]byte{33}, 32))
			if err != nil {
				t.Fatal(err)
			}
			c.config.NamespaceKey = key
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := lifecycleProjectionCache(t)
			change(c)
			if projectionDigest(t, c) == wantDifferent {
				t.Fatal("different projection retained the same lifecycle identity")
			}
		})
	}
}

func TestLifecycleProjectionDigestExcludesCredentialsAndRuntimeState(t *testing.T) {
	c := lifecycleProjectionCache(t)
	want := projectionDigest(t, c)
	c.config.Username = "rotated-user"
	c.config.Password, _ = NewSecret(bytes.Repeat([]byte{34}, 32))
	c.config.TrustPEM = []byte("rotated TLS trust")
	c.tls = &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "changed-verification-name"}
	c.config.MaximumDuration = time.Second
	c.config.CacheTimeout = 100 * time.Millisecond
	c.config.MaximumScopes = 100
	c.config.MaximumPayloadBytes = 4096
	c.config.MaximumConcurrent = 2
	c.config.LookupKeys = []session.DigestKey{{}}
	c.sem <- struct{}{}
	if projectionDigest(t, c) != want {
		t.Fatal("credentials or runtime settings changed projection identity")
	}
	<-c.sem
}

func TestLifecycleProjectionDigestRejectsNilZeroAndClosed(t *testing.T) {
	for _, c := range []*Cache{nil, new(Cache)} {
		if got, err := c.LifecycleProjectionDigest(); got != [32]byte{} || !errors.Is(err, ErrInvalidInput) {
			t.Fatal("uninitialized cache returned projection identity", err)
		}
	}
	c := lifecycleProjectionCache(t)
	c.Close()
	if got, err := c.LifecycleProjectionDigest(); got != [32]byte{} || !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed cache returned projection identity", err)
	}
}

func TestLifecycleProjectionDigestConcurrentClose(t *testing.T) {
	c := lifecycleProjectionCache(t)
	want := projectionDigest(t, c)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				got, err := c.LifecycleProjectionDigest()
				if err == nil && got == want {
					continue
				}
				if got != [32]byte{} || !errors.Is(err, ErrUnavailable) {
					t.Error("concurrent close produced an invalid identity outcome", err)
				}
			}
		}()
	}
	c.Close()
	wg.Wait()
	if got, err := c.LifecycleProjectionDigest(); got != [32]byte{} || !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed cache admitted a later identity read", err)
	}
}

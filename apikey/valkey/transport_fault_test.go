package apikeyvalkey

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// fakeCache constructs a real Cache, TLS probe included, against the fake
// server answering reply.
func fakeCache(t *testing.T, reply func([]string) string) (*Cache, *fakeValkey, error) {
	t.Helper()
	return fakeCacheWith(t, reply, nil)
}

func fakeCacheWith(t *testing.T, reply func([]string) string, edit func(*apikey.PositiveProjectionConfig)) (*Cache, *fakeValkey, error) {
	t.Helper()
	server := startFakeValkey(t, reply)
	fixture, _, _ := admissionFixture(t)
	projection := fixture.state.projection
	if edit != nil {
		edit(&projection)
	}
	config := constructionConfig(t)
	config.Endpoint, config.TrustPEM = server.endpoint, server.trust
	config.MaximumDuration, config.MaximumPayloadBytes = projection.MaximumDuration, projection.MaximumBytes
	cache, err := New(context.Background(), config, projection)
	if cache != nil {
		t.Cleanup(cache.Close)
	}
	return cache, server, err
}

func replacing(name string, out string) func([]string) string {
	return func(command []string) string {
		if strings.EqualFold(strings.Join(command[:min(2, len(command))], " "), name) || strings.EqualFold(command[0], name) {
			return out
		}
		return healthyReply(command)
	}
}

func TestProbeAdmitsOnlyAHealthyStandalonePrimary(t *testing.T) {
	cache, server, err := fakeCache(t, healthyReply)
	if err != nil || cache == nil {
		t.Fatal("a healthy standalone primary was refused", err)
	}
	if seen := server.seen(); !slices.Contains(seen, "INFO") || !slices.Contains(seen, "PING") {
		t.Fatal("the probe did not check topology and liveness", seen)
	}
	for name, tc := range map[string]struct {
		reply func([]string) string
		cause error
	}{
		"cluster info error":     {replacing("INFO cluster", "-ERR synthetic\r\n"), ErrUnavailable},
		"oversized cluster info": {replacing("INFO cluster", bulk(strings.Repeat("x", 8193))), ErrUnavailable},
		"cluster node":           {replacing("INFO cluster", bulk("cluster_enabled:1\r\n")), ErrUnsupportedTopology},
		"replication info error": {replacing("INFO replication", "-ERR synthetic\r\n"), ErrUnavailable},
		"oversized replication":  {replacing("INFO replication", bulk(strings.Repeat("x", 32769))), ErrUnavailable},
		"replica at admission":   {replacing("INFO replication", bulk("role:slave\r\n")), ErrUnsupportedTopology},
		"wrong ping reply":       {replacing("PING", "+PANG\r\n"), ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			cache, _, err := fakeCache(t, tc.reply)
			if !errors.Is(err, tc.cause) || cache != nil {
				t.Fatal("an unhealthy endpoint was admitted or misclassified", err)
			}
			if tc.cause == ErrUnavailable && errors.Is(err, ErrUnsupportedTopology) {
				t.Fatal("a transport fault was reported as an unsupported topology", err)
			}
		})
	}
}

func TestProbeRefusesAnUnreachableEndpoint(t *testing.T) {
	server := startFakeValkey(t, healthyReply)
	fixture, _, _ := admissionFixture(t)
	projection := fixture.state.projection
	config := constructionConfig(t)
	// Port 1 on loopback has no listener; the dial itself fails.
	config.Endpoint, config.TrustPEM = "rediss://localhost:1", server.trust
	config.MaximumDuration, config.MaximumPayloadBytes = projection.MaximumDuration, projection.MaximumBytes
	if cache, err := New(context.Background(), config, projection); !errors.Is(err, ErrUnavailable) || cache != nil {
		t.Fatal("an unreachable endpoint was admitted", err)
	}
}

func TestRuntimeReadAndPublishRefuseUnsafeTransport(t *testing.T) {
	var replica, oversized atomic.Bool
	cache, _, err := fakeCache(t, func(command []string) string {
		switch {
		case replica.Load() && strings.EqualFold(command[0], "INFO") && command[1] == "replication":
			return bulk("role:slave\r\n")
		case oversized.Load() && strings.EqualFold(command[0], "GETRANGE"):
			return bulk(strings.Repeat("x", 65537))
		}
		return healthyReply(command)
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if blob, err := cache.read(ctx, "identity:apikey:p:v1:00"); err != nil || len(blob) != 0 {
		t.Fatal("a healthy empty read failed", err)
	}
	oversized.Store(true)
	if blob, err := cache.read(ctx, "identity:apikey:p:v1:00"); !errors.Is(err, ErrUnavailable) || blob != nil {
		t.Fatal("an oversized stored value was returned", err)
	}
	oversized.Store(false)
	now := time.Now()
	publication := apikey.PositiveProjectionPublication{Ciphertext: []byte("ciphertext"), ReadStartedAt: now.Add(-time.Second), ValidUntil: now.Add(10 * time.Second)}
	if err := cache.publish(ctx, "identity:apikey:p:v1:00", publication); err != nil {
		t.Fatal("a healthy publication failed", err)
	}
	for name, p := range map[string]apikey.PositiveProjectionPublication{
		"empty ciphertext": {ReadStartedAt: publication.ReadStartedAt, ValidUntil: publication.ValidUntil},
		"oversized":        {Ciphertext: make([]byte, 65537), ReadStartedAt: publication.ReadStartedAt, ValidUntil: publication.ValidUntil},
	} {
		if err := cache.publish(ctx, "identity:apikey:p:v1:00", p); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("an unpublishable ciphertext was written", name, err)
		}
	}
	for name, p := range map[string]apikey.PositiveProjectionPublication{
		"read in the future": {Ciphertext: publication.Ciphertext, ReadStartedAt: now.Add(time.Hour), ValidUntil: now.Add(2 * time.Hour)},
		"already expired":    {Ciphertext: publication.Ciphertext, ReadStartedAt: now.Add(-time.Hour), ValidUntil: now.Add(-time.Minute)},
		"sub-millisecond":    {Ciphertext: publication.Ciphertext, ReadStartedAt: now.Add(-time.Second), ValidUntil: time.Now().Add(500 * time.Microsecond)},
	} {
		if err := cache.publish(ctx, "identity:apikey:p:v1:00", p); !errors.Is(err, ErrUnavailable) {
			t.Fatal("a publication outside its validity window was written", name, err)
		}
	}
	replica.Store(true)
	if _, err := cache.read(ctx, "identity:apikey:p:v1:00"); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrUnsupportedTopology) {
		t.Fatal("a failed-over primary was read from, or reported as unsupported", err)
	}
	if err := cache.publish(ctx, "identity:apikey:p:v1:00", publication); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrUnsupportedTopology) {
		t.Fatal("a failed-over primary was written to, or reported as unsupported", err)
	}
}

func TestPublishRefusesADeadlineInsideTheCurrentMillisecond(t *testing.T) {
	// The projection clock stands 100µs into a millisecond; a validity end
	// 400µs later is still in the future but floors to the same millisecond.
	now := time.UnixMilli(time.Now().UnixMilli()).Add(100 * time.Microsecond)
	cache, server, err := fakeCacheWith(t, healthyReply, func(p *apikey.PositiveProjectionConfig) { p.Clock = fixedClock{now: now} })
	if err != nil {
		t.Fatal(err)
	}
	p := apikey.PositiveProjectionPublication{Ciphertext: []byte("ciphertext"), ReadStartedAt: now.Add(-time.Second), ValidUntil: now.Add(400 * time.Microsecond)}
	if err := cache.publish(context.Background(), "identity:apikey:p:v1:00", p); !errors.Is(err, ErrUnavailable) || slices.Contains(server.seen(), "SET") {
		t.Fatal("a publication with no whole millisecond left was written", err)
	}
}

// organizationReader is a stand-in organization source; construction reads
// nothing from it.
type organizationReader struct{}

func (organizationReader) ObserveOrganizationSourceAuthority(context.Context, apikey.OrganizationSourceAuthorityBinding) (apikey.OrganizationSourceAuthorityObservation, error) {
	return apikey.OrganizationSourceAuthorityObservation{}, apikey.ErrDenied
}

func TestNewOrganizationAdmitsAHealthyPrimary(t *testing.T) {
	server := startFakeValkey(t, healthyReply)
	fixture, _, _ := admissionFixture(t)
	projection := fixture.state.projection
	projection.Authority = nil
	config := constructionConfig(t)
	config.Endpoint, config.TrustPEM = server.endpoint, server.trust
	config.MaximumDuration, config.MaximumPayloadBytes = projection.MaximumDuration, projection.MaximumBytes
	cache, err := NewOrganization(context.Background(), config, projection, organizationReader{})
	if err != nil || cache == nil || !cache.state.organization {
		t.Fatal("an organization cache was refused against a healthy primary", err)
	}
	cache.Close()
	config.RetainedConfiguration = verifyOnlyConfiguration(t)
	if cache, err := NewOrganization(context.Background(), config, projection, organizationReader{}); !errors.Is(err, ErrInvalidInput) || cache != nil {
		t.Fatal("an organization cache accepted a retained revision", err)
	}
}

func TestApplyPermissionReductionDelegatesAValidSameTenantDecision(t *testing.T) {
	cache, _, _ := admissionFixture(t)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := apikey.NewKeyID()
	if err != nil {
		t.Fatal(err)
	}
	decision := func(tenant identity.TenantID) apikey.PermissionReductionDecision {
		owner, err := apikey.NewOwner(apikey.OwnerSpec{Kind: apikey.OwnerUser, TenantID: tenant, UserID: "user", Version: 1})
		if err != nil {
			t.Fatal(err)
		}
		d := apikey.PermissionReductionDecision{CommandID: command, KeyID: key, Owner: owner, ExpectedKeyVersion: 1, ExpectedAuthorityVersion: 1, PolicyVersion: 1,
			PriorGrant: []string{"invoice.read", "invoice.write"}, EffectiveCurrentGrant: []string{"invoice.read"}, Grant: []string{"invoice.read"}, Disposition: apikey.PermissionReductionNarrow,
			ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: tenant, ConfigurationID: "automation", Version: 1}}
		if err := d.Validate(); err != nil {
			t.Fatal("fixture decision is invalid", err)
		}
		return d
	}
	// The fixture Store answers apikey.ErrInvalid, so that error proves the
	// valid same-tenant decision reached it.
	if _, err := cache.ApplyPermissionReduction(context.Background(), decision("tenant-a")); !errors.Is(err, apikey.ErrInvalid) || errors.Is(err, ErrInvalidInput) {
		t.Fatal("a valid permission reduction was not delegated to the native store", err)
	}
	if _, err := cache.ApplyPermissionReduction(context.Background(), decision("tenant-b")); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("a permission reduction for another tenant was delegated", err)
	}
}

func TestDialRefusesASocketTheAbortAlreadyClaimed(t *testing.T) {
	for name, hooks := range map[string]*struct {
		afterDial  func(*socketSet)
		registered func(net.Conn)
	}{
		// The abort closed the socket set between the dial and registration,
		// so the new socket is closed and never handed to the driver.
		"closed set": {afterDial: func(s *socketSet) { s.close() }},
		// The socket was closed under the dial before its deadline was set.
		"closed socket": {registered: func(raw net.Conn) { _ = raw.Close() }},
	} {
		t.Run(name, func(t *testing.T) {
			dialHooks.Store(hooks)
			t.Cleanup(func() { dialHooks.Store(nil) })
			if cache, _, err := fakeCache(t, healthyReply); !errors.Is(err, ErrUnavailable) || cache != nil {
				t.Fatal("a dial whose socket was claimed by the abort was admitted", err)
			}
		})
	}
}

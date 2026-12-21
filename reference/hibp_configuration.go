package reference

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	clock "github.com/faustbrian/go-clock"
	httpclient "github.com/faustbrian/go-http-client/v2"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
)

// HIBPConfiguration opts into the canonical padded, memory-cached Reference
// provider. ModuleVersion and SecurityContactURL form the prescribed nonsecret
// User-Agent. PolicyVersion is the immutable provider profile, not the numeric
// audit/risk policy version. The policy must select HIBP with a 24-hour cache TTL.
//
// The three additional resource bounds are explicit: MaxWaiters is 1..1024,
// MaxCandidateBytes 1..1MiB and CacheBytes 1KiB..128MiB. Observation selects the
// existing required audit delivery and optional telemetry. Dependencies remain
// borrowed, bounded and concurrent-safe; do not mutate inputs during calls.
// Construction grants no password acceptance or mutation authority.
type HIBPConfiguration struct {
	ModuleVersion      string
	SecurityContactURL string
	PolicyVersion      string
	MaxWaiters         uint32
	MaxCandidateBytes  int
	CacheBytes         int64
	Observation        hibp.ObservationConfig
}

// HIBPScreening owns only the existing provider Client and immutable neutral
// observed composition. It adds no workers, stores, lifecycle journal or policy
// evaluator. Zero denies. Copies share the same concurrent-safe Client; the host
// stops and joins calling goroutines before Close and borrowed audit/telemetry
// shutdown. Close drains provider work, not synchronous host audit callbacks.
type HIBPScreening struct {
	client      *hibp.Client
	provider    hibp.SignalProvider
	observation hibp.ObservationConfig // original borrowed audit/telemetry owners for selected native composition
}

// NewHIBPScreening selects Reference defaults from REFERENCE_CONFIGURATION's
// hibp.* rows: enabled private LRU cache, 10,000 prefixes/24h, singleflight,
// padding, 1MiB response limit, count limit 1 billion, outbound concurrency 8
// and total timeout 10s. The existing Client enforces the fixed HTTPS endpoint
// and all bounds. This explicit constructor is opt-in; existing graphs and
// core-only alternate profiles are unchanged. No provider or audit IO occurs.
// ctx bounds construction/failed-construction cleanup only and is not retained
// as a parent of later independent assessments. Cancellation preserves identity.
func NewHIBPScreening(ctx context.Context, c HIBPConfiguration, transport *httpclient.Client, wall clock.Clock, policy risk.Policy) (*HIBPScreening, error) {
	if ctx == nil {
		return nil, hibp.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	agent, ok := referenceHIBPUserAgent(c.ModuleVersion, c.SecurityContactURL)
	if !ok {
		return nil, hibp.ErrInvalidConfiguration
	}
	checker, err := hibp.New(hibp.Config{
		UserAgent: agent, AddPadding: true, CacheEntries: 10000, CacheTTL: 24 * time.Hour,
		ResponseBytes: 1 << 20, MaxBreachCount: 1000000000, OutboundConcurrency: 8, Timeout: 10 * time.Second,
		PolicyVersion: c.PolicyVersion, MaxWaiters: c.MaxWaiters, MaxCandidateBytes: c.MaxCandidateBytes, CacheBytes: c.CacheBytes,
	}, transport, wall)
	if err != nil {
		return nil, hibp.ErrInvalidConfiguration
	}
	client := checker.(*hibp.Client) // New documents this concrete lifecycle owner.
	observed, err := hibp.NewObservedChecker(client, c.Observation)
	if err == nil {
		var provider hibp.SignalProvider
		provider, err = hibp.NewObservedSignalProvider(observed, policy)
		if err == nil {
			return &HIBPScreening{client: client, provider: provider, observation: c.Observation}, nil
		}
	}
	// Construction has started no work; release the isolated Client on failure,
	// without closing or transferring its borrowed transport/audit dependencies.
	cleanup, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_ = client.Close(cleanup)
	return nil, hibp.ErrInvalidConfiguration
}

func referenceHIBPUserAgent(version, contact string) (string, bool) {
	if len(version) == 0 || len(version) > 64 || len(contact) == 0 || len(contact) > 256 {
		return "", false
	}
	for _, r := range version {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-+", r)) {
			return "", false
		}
	}
	parsed, err := url.Parse(contact)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" {
		return "", false
	}
	for _, r := range contact {
		if r < 33 || r > 126 || r == '(' || r == ')' {
			return "", false
		}
	}
	agent := "golib-identity-reference/" + version + " (+" + contact + ")"
	return agent, len(agent) <= 256
}

// Assess preserves the original exact-byte candidate, caller bindings and audit
// attribution through the actual observed neutral provider. It returns evidence,
// never acceptance: the existing risk/password workflow must consume it. Errors,
// unavailable/unknown evidence and unacknowledged audit never become clean facts.
func (s *HIBPScreening) Assess(ctx context.Context, request hibp.CheckRequest) (risk.Signal, error) {
	if s == nil || s.provider == nil {
		return risk.Signal{}, hibp.ErrInvalidConfiguration
	}
	return s.provider.Assess(ctx, request)
}

// Close delegates to the existing idempotent Client shutdown and private-cache
// release. It does not emit configuration/cache-reset events, mutate policy or
// close borrowed transport/audit/telemetry owners. Context bounds remain required.
func (s *HIBPScreening) Close(ctx context.Context) error {
	if s == nil || s.client == nil {
		return hibp.ErrInvalidConfiguration
	}
	return s.client.Close(ctx)
}

// Format hides borrowed sink/telemetry configuration and deployment metadata.
func (HIBPConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HIBPConfiguration(redacted)")
}

// MarshalJSON rejects automatic export of borrowed deployment configuration.
func (HIBPConfiguration) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

// MarshalText rejects automatic textual export of borrowed configuration.
func (HIBPConfiguration) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

// Format redacts the provider owner rather than exposing cache/config internals.
func (HIBPScreening) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HIBPScreening(redacted)")
}

// MarshalJSON rejects accidental owner export; it is not lifecycle state.
func (HIBPScreening) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

// MarshalText rejects automatic textual owner export.
func (HIBPScreening) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

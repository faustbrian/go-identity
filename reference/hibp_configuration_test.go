package reference_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
	httpclient "github.com/faustbrian/go-http-client/v2"
	identity "github.com/faustbrian/go-identity"
	ref "github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	password "github.com/faustbrian/go-password/v2"
)

const configuredHIBPCandidate = "synthetic-configured-hibp-only"

type configuredHIBPClock struct{ nanos atomic.Int64 }

func (c *configuredHIBPClock) Now() time.Time { return time.Unix(0, c.nanos.Load()).UTC() }

// This acknowledgement seam proves observed composition, not durable storage.
type configuredHIBPAudit struct {
	mu      sync.Mutex
	records []audit.Record
	fail    bool
}

func (s *configuredHIBPAudit) Append(ctx context.Context, record audit.Record) (audit.AppendResult, error) {
	batch, err := s.AppendBatch(ctx, []audit.Record{record})
	if err != nil {
		return audit.AppendResult{}, err
	}
	return batch.Results[0], nil
}

func (s *configuredHIBPAudit) AppendBatch(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
	if _, bounded := ctx.Deadline(); !bounded {
		return audit.BatchResult{}, errors.New("unbounded audit")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return audit.BatchResult{}, errors.New("synthetic audit unavailable")
	}
	s.records = append(s.records, records...)
	var result audit.BatchResult
	for _, record := range records {
		result.Results = append(result.Results, audit.AppendResult{RecordID: record.ID(), Status: audit.AppendAccepted})
	}
	return result, nil
}

func configuredHIBPPolicy(t testing.TB, ttl time.Duration) risk.Policy {
	t.Helper()
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, HIBP: risk.HIBPPolicy{CacheTTL: ttl, Operations: []risk.Action{"identity.password.signup"}},
		Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
			{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status"}},
			{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status"}},
			{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status"}},
			{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status"}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func configuredHIBPRequest(t *testing.T) hibp.CheckRequest {
	t.Helper()
	candidate, err := password.NewSecret([]byte(configuredHIBPCandidate))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(candidate.Destroy)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return hibp.CheckRequest{OperationID: "identity.password.signup", TenantID: "AQEBAQEBAQEBAQEBAQEBAQ", Action: "identity.password.signup", Purpose: "signup", SubjectScope: "password-signup", PolicyVersion: "configured-v1", ReplayID: command, Candidate: candidate,
		Attribution: &hibp.SecurityAttribution{CommandID: command, CorrelationID: command, Actor: audit.ActorInput{Kind: audit.ActorSystem, ID: "AgICAgICAgICAgICAgICAg"}, AttemptID: identity.PreAuthTransactionID(command), PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", PolicyVersion: 3}}
}

func configuredHIBPFixture(t *testing.T, handler http.HandlerFunc) (*httpclient.Client, *configuredHIBPClock, *configuredHIBPAudit, ref.HIBPConfiguration) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	borrowed, err := httpclient.New(httpclient.Config{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = borrowed.Close() })
	wall := &configuredHIBPClock{}
	wall.nanos.Store(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC).UnixNano())
	sink := &configuredHIBPAudit{}
	return borrowed, wall, sink, ref.HIBPConfiguration{ModuleVersion: "v1.0.0-test", SecurityContactURL: "https://example.test/security", PolicyVersion: "configured-v1", MaxWaiters: 16, MaxCandidateBytes: 128, CacheBytes: 1 << 20,
		Observation: hibp.ObservationConfig{Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second}}
}

func configuredHIBPDecision(t *testing.T, policy risk.Policy, request hibp.CheckRequest, signal risk.Signal, now time.Time) risk.DecisionAction {
	t.Helper()
	binding := risk.Context{Tenant: string(request.TenantID), Operation: request.Action, Attempt: string(request.ReplayID), Now: now, IndependentFactor: true}
	status := risk.Signal{Tenant: binding.Tenant, Operation: binding.Operation, Attempt: binding.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}
	assessment, err := policy.Assess(t.Context(), binding, []risk.Signal{status, signal})
	if err != nil {
		t.Fatal("actual policy could not consume the configured provider evidence", err)
	}
	return assessment.Decision.Action
}

func TestConfiguredHIBPConsumerCachesProviderDataButAuditsEachCaller(t *testing.T) {
	var calls atomic.Int32
	digest := sha1.Sum([]byte(configuredHIBPCandidate))
	hexDigest := strings.ToUpper(hex.EncodeToString(digest[:]))
	borrowed, wall, sink, config := configuredHIBPFixture(t, func(w http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.URL.Scheme != "" || request.Host != "api.pwnedpasswords.com" || request.URL.Path != "/range/"+hexDigest[:5] || request.URL.RawQuery != "" || request.Header.Get("Add-Padding") != "true" || request.Header.Get("User-Agent") != "golib-identity-reference/v1.0.0-test (+https://example.test/security)" || request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" {
			t.Error("configured consumer changed the fixed prefix-only privacy profile")
		}
		fmt.Fprint(w, "00000000000000000000000000000000000:0\r\n")
	})
	policy := configuredHIBPPolicy(t, 24*time.Hour)
	owner, err := ref.NewHIBPScreening(t.Context(), config, borrowed, wall, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close(context.Background()) })
	firstRequest := configuredHIBPRequest(t)
	first, err := owner.Assess(t.Context(), firstRequest)
	if err != nil || first.State != risk.SignalClean || configuredHIBPDecision(t, policy, firstRequest, first, wall.Now()) != risk.Allow {
		t.Fatal("clean configured evidence did not reach actual risk policy", err)
	}
	wall.nanos.Add(int64(23 * time.Hour))
	secondRequest := configuredHIBPRequest(t)
	secondRequest.TenantID = "BAQEBAQEBAQEBAQEBAQEBA"
	second, err := owner.Assess(t.Context(), secondRequest)
	if err != nil || calls.Load() != 1 || second.ObservedAt != first.ObservedAt || second.ProviderValidUntil != first.ProviderValidUntil || second.ExpiresAt.After(second.ProviderValidUntil) || !second.CheckedAt.Equal(wall.Now()) || second.Tenant != string(secondRequest.TenantID) || second.Attempt != string(secondRequest.ReplayID) || configuredHIBPDecision(t, policy, secondRequest, second, wall.Now()) != risk.Allow {
		t.Fatal("cache hit renewed provider age or replayed caller binding", err)
	}
	sink.mu.Lock()
	records := append([]audit.Record(nil), sink.records...)
	sink.mu.Unlock()
	if len(records) != 2 || records[0].ID() == records[1].ID() || records[0].Context().TenantID() == records[1].Context().TenantID() {
		t.Fatal("cached provider data replaced per-caller audit attribution")
	}
	for _, record := range records {
		wire, err := audit.CanonicalJSON(record)
		if err != nil || !strings.Contains(string(wire), "identity.hibp.query_range") || strings.Contains(string(wire), configuredHIBPCandidate) || strings.Contains(string(wire), hexDigest) || strings.Contains(string(wire), hexDigest[5:]) {
			t.Fatal("configured consumer exposed candidate or hash material")
		}
	}
	wall.nanos.Add(int64(time.Hour))
	if _, err := owner.Assess(t.Context(), configuredHIBPRequest(t)); err != nil || calls.Load() != 2 {
		t.Fatal("original canonical cache expiry did not refetch", err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Assess(t.Context(), configuredHIBPRequest(t)); !errors.Is(err, hibp.ErrClosed) {
		t.Fatal("closed configured consumer remained usable", err)
	}
}

func TestConfiguredHIBPConsumerDeniesBreachOutageAndAuditLoss(t *testing.T) {
	for _, mode := range []string{"breach", "outage", "audit"} {
		t.Run(mode, func(t *testing.T) {
			digest := sha1.Sum([]byte(configuredHIBPCandidate))
			suffix := strings.ToUpper(hex.EncodeToString(digest[:]))[5:]
			borrowed, wall, sink, config := configuredHIBPFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				if mode == "outage" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if mode == "breach" {
					fmt.Fprintf(w, "%s:7\n", suffix)
					return
				}
				fmt.Fprint(w, "00000000000000000000000000000000000:0\n")
			})
			sink.fail = mode == "audit"
			policy := configuredHIBPPolicy(t, 24*time.Hour)
			owner, err := ref.NewHIBPScreening(t.Context(), config, borrowed, wall, policy)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = owner.Close(context.Background()) })
			request := configuredHIBPRequest(t)
			signal, err := owner.Assess(t.Context(), request)
			if mode == "breach" {
				if err != nil || signal.State != risk.SignalPositive || signal.BreachCount != 7 {
					t.Fatal("breach lost neutral evidence", err)
				}
			} else if err == nil || signal.State != risk.SignalUnavailable || signal.BreachCount != 0 {
				t.Fatal("unavailable evidence became clean")
			}
			if configuredHIBPDecision(t, policy, request, signal, wall.Now()) != risk.Deny {
				t.Fatal("configured provider denied by neither actual policy nor independent-factor rule")
			}
		})
	}
}

func TestConfiguredHIBPConsumerRejectsInvalidConfigurationAndBindings(t *testing.T) {
	var calls atomic.Int32
	borrowed, wall, _, config := configuredHIBPFixture(t, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
	policy := configuredHIBPPolicy(t, 24*time.Hour)
	for _, edit := range []func(*ref.HIBPConfiguration){
		func(c *ref.HIBPConfiguration) { c.ModuleVersion = "" }, func(c *ref.HIBPConfiguration) { c.ModuleVersion = "v1 with space" },
		func(c *ref.HIBPConfiguration) {
			c.SecurityContactURL = "https://example.test/" + strings.Repeat("x", 257)
		},
		func(c *ref.HIBPConfiguration) { c.SecurityContactURL = "http://example.test/security" }, func(c *ref.HIBPConfiguration) { c.SecurityContactURL = "https://user:secret@example.test/security" },
		func(c *ref.HIBPConfiguration) {
			c.SecurityContactURL = "https://example.test/security?credential=redacted"
		}, func(c *ref.HIBPConfiguration) { c.PolicyVersion = "" },
		func(c *ref.HIBPConfiguration) { c.MaxWaiters = 0 }, func(c *ref.HIBPConfiguration) { c.MaxCandidateBytes = 0 }, func(c *ref.HIBPConfiguration) { c.CacheBytes = 0 },
		func(c *ref.HIBPConfiguration) { c.Observation.AuditTimeout = 0 },
	} {
		invalid := config
		edit(&invalid)
		if owner, err := ref.NewHIBPScreening(t.Context(), invalid, borrowed, wall, policy); !errors.Is(err, hibp.ErrInvalidConfiguration) || owner != nil {
			t.Fatal("invalid selected reference profile admitted", err)
		}
	}
	if owner, err := ref.NewHIBPScreening(t.Context(), config, borrowed, wall, configuredHIBPPolicy(t, time.Hour)); !errors.Is(err, hibp.ErrInvalidConfiguration) || owner != nil {
		t.Fatal("incompatible provider-policy TTL admitted", err)
	}
	owner, err := ref.NewHIBPScreening(t.Context(), config, borrowed, wall, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close(context.Background()) })
	request := configuredHIBPRequest(t)
	request.PolicyVersion = "foreign"
	if _, err := owner.Assess(t.Context(), request); err == nil {
		t.Fatal("foreign configured policy admitted")
	}
	request = configuredHIBPRequest(t)
	request.Attribution.CommandID = "AQEBAQEBAQEBAQEBAQEBAQ"
	if _, err := owner.Assess(t.Context(), request); err == nil {
		t.Fatal("foreign original audit command admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if owner, err := ref.NewHIBPScreening(ctx, config, borrowed, wall, policy); owner != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled construction admitted an owner", err)
	}
	if _, err := owner.Assess(ctx, configuredHIBPRequest(t)); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation identity lost", err)
	}
	if calls.Load() != 0 {
		t.Fatal("invalid configuration/binding/cancellation reached provider")
	}
	if got := fmt.Sprintf("%#v", config); got != "reference.HIBPConfiguration(redacted)" {
		t.Fatal("configuration formatting exposed borrowed internals")
	}
	if _, err := json.Marshal(config); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("configuration serialization was not rejected", err)
	}
	if got := fmt.Sprintf("%#v", *owner); got != "reference.HIBPScreening(redacted)" {
		t.Fatal("owner formatting exposed cache/config internals")
	}
	if _, err := json.Marshal(owner); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("owner serialization was not rejected", err)
	}
	var zero ref.HIBPScreening
	if _, err := zero.Assess(t.Context(), request); !errors.Is(err, hibp.ErrInvalidConfiguration) {
		t.Fatal("zero owner admitted evidence", err)
	}
	if err := zero.Close(t.Context()); !errors.Is(err, hibp.ErrInvalidConfiguration) {
		t.Fatal("zero owner shutdown misreported", err)
	}
}

func FuzzConfiguredHIBPMetadata(f *testing.F) {
	for _, seed := range [][2]string{{"v1.0.0", "https://example.test/security"}, {"", ""}, {"bad version", "http://example.test"}, {"v1", "https://user:secret@example.test"}, {"v1", "https://example.test/" + strings.Repeat("x", 257)}} {
		f.Add(seed[0], seed[1])
	}
	borrowed, err := httpclient.New(httpclient.Config{Transport: &http.Transport{}})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = borrowed.Close() })
	wall := &configuredHIBPClock{}
	wall.nanos.Store(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC).UnixNano())
	policy := configuredHIBPPolicy(f, 24*time.Hour)
	sink := &configuredHIBPAudit{}
	f.Fuzz(func(t *testing.T, version, contact string) {
		if len(version) > 4096 || len(contact) > 4096 {
			return
		}
		owner, err := ref.NewHIBPScreening(t.Context(), ref.HIBPConfiguration{ModuleVersion: version, SecurityContactURL: contact, PolicyVersion: "configured-v1", MaxWaiters: 16, MaxCandidateBytes: 128, CacheBytes: 1 << 20,
			Observation: hibp.ObservationConfig{Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second}}, borrowed, wall, policy)
		if err != nil {
			if owner != nil || !errors.Is(err, hibp.ErrInvalidConfiguration) {
				t.Fatal("invalid metadata returned an owner or unbounded error")
			}
			return
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if owner == nil || owner.Close(ctx) != nil {
			t.Fatal("accepted metadata did not release its bounded owner")
		}
	})
}

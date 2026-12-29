package valkey

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// discoveryPolicyConfig is the fixture policy, with passkey discovery as set.
func discoveryPolicyConfig(passkeyDiscovery bool) risk.PolicyConfig {
	return risk.PolicyConfig{Version: 3, PasskeyDiscovery: passkeyDiscovery, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
	}}
}

// discoveryFixture is a passkey-discovery policy, its one digest key and an
// identifier-free discovery command its coordinator prepared.
func discoveryFixture(t *testing.T) (risk.Policy, risk.CounterDigestKey, risk.CounterCommand) {
	t.Helper()
	p, err := risk.NewPolicy(discoveryPolicyConfig(true))
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewCounterDigestKey(9, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: p, Keys: []risk.CounterDigestKey{key}, Store: unusedStore{}, Clock: func() time.Time { return time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC) }, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	command, err := c.Prepare(risk.Context{Tenant: "tenant", Operation: "identity.passkey.signin-options", Attempt: "discovery-attempt"}, risk.Subject{Network: "192.0.2.1", Device: "device"}, risk.BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	if targets := command.Bindings().Targets; len(targets) != 3 {
		t.Fatal("the discovery fixture did not freeze three dimensions", len(targets))
	}
	return p, key, command
}

// Identifier-free discovery commands carry three dimensions: risk freezes
// tenant, network and device before any account is resolved. The valkey
// owner must address exactly the command it was handed, not re-admit the
// operation's four-dimension Authentication profile and refuse it.
func TestDiscoveryCommandsWithThreeDimensionsArePlanned(t *testing.T) {
	p, key, command := discoveryFixture(t)
	layout, err := newCommandLayout("discovery", bytes.Repeat([]byte{1}, 32), p, []risk.CounterDigestKey{key})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := layout.prepare(command, [16]byte{1})
	if err != nil {
		t.Fatal("the valkey owner refused an identifier-free discovery command", err)
	}
	if len(plan.targets) != 3 || !strings.Contains(plan.keys[len(plan.keys)-1], ":counter:") {
		t.Fatal("the discovery plan did not address the command's three counters", len(plan.targets))
	}
}

// Recovery rebuilds a plan from authenticated journal history, where no
// command exists. A discovery attempt's history carries the same three
// dimensions and must reconstruct the same plan the live command had.
func TestDiscoveryHistoryReconstructsTheDiscoveryPlan(t *testing.T) {
	p, key, command := discoveryFixture(t)
	secret := bytes.Repeat([]byte{1}, 32)
	layout, err := newCommandLayout("discovery", secret, p, []risk.CounterDigestKey{key})
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewVelocityReplayIdentity("discovery", secret)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := replay.Attempt(command)
	if err != nil {
		t.Fatal(err)
	}
	b := command.Bindings()
	issuer, reader, _, _ := risk.NewVelocityRecoveryAuthorities()
	lease, err := issuer.Lease(risk.VelocityLeaseBinding{Tenant: b.Tenant, Namespace: replay.Namespace(), Epoch: [16]byte{1}, Generation: 1, Owner: [16]byte{2}, ExpiresAt: b.PreparedAt.Add(time.Minute)}, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	facts := risk.VelocityHistoryBinding{ID: strings.Repeat("A", 43), Position: 1, Tenant: b.Tenant, Namespace: replay.Namespace(), Attempt: digest, Fingerprint: b.Fingerprint, Operation: b.Operation, Phase: b.Phase, PolicyVersion: b.PolicyVersion, PreparedAt: b.PreparedAt, RecordedAt: b.PreparedAt, Window: b.Window, Limit: b.Limit, Outcome: risk.VelocityHistoryCommitted}
	for _, target := range b.Targets {
		facts.Targets = append(facts.Targets, risk.CounterTarget{Dimension: target.Dimension, Keys: slices.Clone(target.Keys)})
		facts.Snapshot = append(facts.Snapshot, risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: b.PreparedAt, WindowStartedAt: b.PreparedAt, WindowExpiresAt: b.PreparedAt.Add(b.Window)})
	}
	history, err := issuer.History(lease, facts)
	if err != nil {
		t.Fatal(err)
	}
	live, err := layout.prepare(command, [16]byte{1})
	if err != nil {
		t.Fatal("the live discovery command was refused", err)
	}
	plan, snapshots, err := layout.history(context.Background(), reader, lease, history)
	if err != nil {
		t.Fatal("authenticated discovery history was refused", err)
	}
	if !reflect.DeepEqual(plan, live) || len(snapshots) != 3 {
		t.Fatal("discovery history did not rebuild the live command's plan", len(snapshots))
	}
}

// Authenticated history whose dimensions are not ones the policy prepares,
// here the discovery set out of order, is still refused.
func TestHistoryWithReorderedDimensionsIsRefused(t *testing.T) {
	p, key, command := discoveryFixture(t)
	secret := bytes.Repeat([]byte{1}, 32)
	layout, err := newCommandLayout("discovery", secret, p, []risk.CounterDigestKey{key})
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewVelocityReplayIdentity("discovery", secret)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := replay.Attempt(command)
	if err != nil {
		t.Fatal(err)
	}
	b := command.Bindings()
	issuer, reader, _, _ := risk.NewVelocityRecoveryAuthorities()
	lease, err := issuer.Lease(risk.VelocityLeaseBinding{Tenant: b.Tenant, Namespace: replay.Namespace(), Epoch: [16]byte{1}, Generation: 1, Owner: [16]byte{2}, ExpiresAt: b.PreparedAt.Add(time.Minute)}, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	facts := risk.VelocityHistoryBinding{ID: strings.Repeat("A", 43), Position: 1, Tenant: b.Tenant, Namespace: replay.Namespace(), Attempt: digest, Fingerprint: b.Fingerprint, Operation: b.Operation, Phase: b.Phase, PolicyVersion: b.PolicyVersion, PreparedAt: b.PreparedAt, RecordedAt: b.PreparedAt, Window: b.Window, Limit: b.Limit, Outcome: risk.VelocityHistoryCommitted}
	targets := slices.Clone(b.Targets)
	targets[1], targets[2] = targets[2], targets[1]
	for _, target := range targets {
		facts.Targets = append(facts.Targets, risk.CounterTarget{Dimension: target.Dimension, Keys: slices.Clone(target.Keys)})
		facts.Snapshot = append(facts.Snapshot, risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: b.PreparedAt, WindowStartedAt: b.PreparedAt, WindowExpiresAt: b.PreparedAt.Add(b.Window)})
	}
	history, err := issuer.History(lease, facts)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := layout.history(context.Background(), reader, lease, history); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("history with dimensions the policy never prepares was planned", err)
	}
}

// discoveryHistory records command's committed journal history under the
// "discovery" namespace and returns the lease, history and journal reader.
func discoveryHistory(t *testing.T, command risk.CounterCommand) (risk.VelocityLease, risk.VelocityHistory, risk.VelocityJournalVerifier) {
	t.Helper()
	return discoveryHistoryWith(t, command, func(*risk.VelocityHistoryBinding) {})
}

// discoveryHistoryWith is discoveryHistory with the journal facts changed by
// mutate before the issuer authenticates them.
func discoveryHistoryWith(t *testing.T, command risk.CounterCommand, mutate func(*risk.VelocityHistoryBinding)) (risk.VelocityLease, risk.VelocityHistory, risk.VelocityJournalVerifier) {
	t.Helper()
	replay, err := risk.NewVelocityReplayIdentity("discovery", bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := replay.Attempt(command)
	if err != nil {
		t.Fatal(err)
	}
	b := command.Bindings()
	issuer, reader, _, _ := risk.NewVelocityRecoveryAuthorities()
	lease, err := issuer.Lease(risk.VelocityLeaseBinding{Tenant: b.Tenant, Namespace: replay.Namespace(), Epoch: [16]byte{1}, Generation: 1, Owner: [16]byte{2}, ExpiresAt: b.PreparedAt.Add(time.Minute)}, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	facts := risk.VelocityHistoryBinding{ID: strings.Repeat("A", 43), Position: 1, Tenant: b.Tenant, Namespace: replay.Namespace(), Attempt: digest, Fingerprint: b.Fingerprint, Operation: b.Operation, Phase: b.Phase, PolicyVersion: b.PolicyVersion, PreparedAt: b.PreparedAt, RecordedAt: b.PreparedAt, Window: b.Window, Limit: b.Limit, Outcome: risk.VelocityHistoryCommitted}
	for _, target := range b.Targets {
		facts.Targets = append(facts.Targets, risk.CounterTarget{Dimension: target.Dimension, Keys: slices.Clone(target.Keys)})
		facts.Snapshot = append(facts.Snapshot, risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: b.PreparedAt, WindowStartedAt: b.PreparedAt, WindowExpiresAt: b.PreparedAt.Add(b.Window)})
	}
	mutate(&facts)
	history, err := issuer.History(lease, facts)
	if err != nil {
		t.Fatal(err)
	}
	return lease, history, reader
}

// Journal history may carry any alias text risk accepts, but only a native
// counter key this layout can address is planned; anything else is refused.
func TestHistoryRefusesAnAliasThatIsNotANativeCounterKey(t *testing.T) {
	on, key, command := discoveryFixture(t)
	layout, err := newCommandLayout("discovery", bytes.Repeat([]byte{1}, 32), on, []risk.CounterDigestKey{key})
	if err != nil {
		t.Fatal(err)
	}
	lease, history, reader := discoveryHistoryWith(t, command, func(b *risk.VelocityHistoryBinding) {
		b.Targets[0].Keys[0].Encoded = "not-a-counter-key"
	})
	if _, _, err := layout.history(context.Background(), reader, lease, history); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("an alias that is not a native counter key was planned", err)
	}
}

// Discovery history recorded while passkey discovery was on still restores
// after the policy turns it off, so the flag change does not stall recovery.
// A live discovery command under that policy is still refused.
func TestDiscoveryHistoryRestoresAfterDiscoveryIsTurnedOff(t *testing.T) {
	on, key, command := discoveryFixture(t)
	off, err := risk.NewPolicy(discoveryPolicyConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{1}, 32)
	before, err := newCommandLayout("discovery", secret, on, []risk.CounterDigestKey{key})
	if err != nil {
		t.Fatal(err)
	}
	after, err := newCommandLayout("discovery", secret, off, []risk.CounterDigestKey{key})
	if err != nil {
		t.Fatal(err)
	}
	live, err := before.prepare(command, [16]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	lease, history, reader := discoveryHistory(t, command)
	plan, snapshots, err := after.history(context.Background(), reader, lease, history)
	if err != nil {
		t.Fatal("discovery history was refused after discovery was turned off", err)
	}
	if !reflect.DeepEqual(plan, live) || len(snapshots) != 3 {
		t.Fatal("restored discovery history did not rebuild the original plan", len(snapshots))
	}
	if off.AdmitsCounterDimensions(command.Bindings().Operation, risk.BeforeCredential, targetDimensions(command.Bindings().Targets)) {
		t.Fatal("a live discovery command's dimensions were admitted with discovery off")
	}
	elsewhere, err := newCommandLayout("elsewhere", secret, off, []risk.CounterDigestKey{key})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := elsewhere.history(context.Background(), reader, lease, history); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("history was restored into another namespace's layout", err)
	}
}

// A profile window that is not a whole number of microseconds passes risk's
// policy validation, but the native wire carries microseconds, so the owner
// refuses such a command rather than round its window.
func TestPrepareRefusesAWindowThatIsNotWholeMicroseconds(t *testing.T) {
	config := discoveryPolicyConfig(false)
	config.Profiles[0].Window, config.Profiles[0].EvidenceTTL = time.Minute+time.Nanosecond, time.Minute
	p, err := risk.NewPolicy(config)
	if err != nil {
		t.Fatal("the fixture policy was refused", err)
	}
	key, err := risk.NewCounterDigestKey(9, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: p, Keys: []risk.CounterDigestKey{key}, Store: unusedStore{}, Clock: func() time.Time { return time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC) }, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	command, err := c.Prepare(risk.Context{Tenant: "tenant", Operation: "identity.password.signin", Attempt: "window-attempt"}, risk.Subject{Network: "192.0.2.1", Device: "device", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	layout, err := newCommandLayout("window", bytes.Repeat([]byte{1}, 32), p, []risk.CounterDigestKey{key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := layout.prepare(command, [16]byte{1}); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("a command whose window is not whole microseconds was planned", err)
	}
}

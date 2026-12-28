//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

// A discovery-on attempt left pending is found again after discovery is
// turned off, by its own recorded binding, and resolves once: the rebuilt
// command stays refused and the original command reads the committed result.
func testVelocityRecordedPending(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	policy := func(discovery bool) risk.Policy {
		p, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, PasskeyDiscovery: discovery, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
			{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, err := risk.NewCounterDigestKey(9, wrappingKey(9))
	if err != nil {
		t.Fatal(err)
	}
	on, off := policy(true), policy(false)
	journalFor := func(p risk.Policy) VelocityJournal {
		j, err := NewVelocityJournal(VelocityJournalConfig{Pool: pool, Schema: "risk_store", Namespace: "reference/recorded", JournalKey: wrappingKey(5), Policy: p, Keys: []risk.CounterDigestKey{key}, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	prepare := func(p risk.Policy, subject risk.Subject) risk.CounterCommand {
		coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: p, Keys: []risk.CounterDigestKey{key}, Store: neverVelocityStore{}, Clock: func() time.Time { return now }, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		command, err := coordinator.Prepare(risk.Context{Tenant: "recorded-tenant", Operation: "identity.passkey.signin-options", Attempt: "recorded-attempt"}, subject, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	original := prepare(on, risk.Subject{Network: "192.0.2.1", Device: "device"})
	if _, err := journalFor(on).RecordAttempt(ctx, original); err != nil {
		t.Fatal(err)
	}
	offJournal := journalFor(off)
	rebuilt := prepare(off, risk.Subject{Network: "192.0.2.1", Device: "device", IdentifierDigest: strings.Repeat("a", 64)})
	if rebuilt.Bindings().Fingerprint == original.Bindings().Fingerprint {
		t.Fatal("the fixture did not change the fingerprint")
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	recorded, sequence, state, err := offJournal.state.velocityRecorded(ctx, tx, rebuilt)
	_ = tx.Rollback(ctx)
	if err != nil || state != "pending" || recorded.Fingerprint != original.Bindings().Fingerprint || recorded.PolicyVersion != 3 || recorded.Window != 5*time.Minute || recorded.Limit != 10 || len(recorded.Targets) != 3 {
		t.Fatal("the recorded binding was not read from the original row", err, state, len(recorded.Targets))
	}
	for i, target := range original.Bindings().Targets {
		if recorded.Targets[i].Dimension != target.Dimension || recorded.Targets[i].Keys[0] != target.Keys[0] {
			t.Fatal("the recorded targets differ from the original command", i)
		}
	}
	if _, err := offJournal.originalRecoverableAttempt(ctx, rebuilt); err != nil {
		t.Fatal("the recorded pending row was not bound for recovery", err)
	}
	observed := now.UTC().Truncate(time.Microsecond)
	snapshot := make([]risk.Counter, len(recorded.Targets))
	for i, target := range recorded.Targets {
		snapshot[i] = risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: observed, WindowStartedAt: observed, WindowExpiresAt: observed.Add(5 * time.Minute)}
	}
	// Concurrent recoveries race the compare-and-set; one writes, the rest find
	// the same committed snapshot and write nothing.
	var wg sync.WaitGroup
	failures := make([]error, 4)
	for i := range failures {
		wg.Add(1)
		go func() {
			defer wg.Done()
			failures[i] = offJournal.state.retainRecorded(ctx, sequence, recorded, snapshot)
		}()
	}
	wg.Wait()
	for _, err := range failures {
		if err != nil {
			t.Fatal("a concurrent recovery of the same receipt failed", err)
		}
	}
	var outcome string
	var snapshots int
	if err := pool.Raw().QueryRow(ctx, `SELECT outcome,(SELECT count(*) FROM risk_store.velocity_snapshots s WHERE s.sequence=a.sequence) FROM risk_store.velocity_attempts a WHERE sequence=$1`, sequence).Scan(&outcome, &snapshots); err != nil || outcome != "committed" || snapshots != 3 {
		t.Fatal("the recorded row was not committed exactly once", err, outcome, snapshots)
	}
	result, err := journalFor(on).ReadResult(ctx, original)
	if err != nil {
		t.Fatal("the original command does not read the resolved row", err)
	}
	if got, stored, err := result.Declaration(original); err != nil || got != risk.CounterCommitted || !velocitySnapshotsEqual(stored, snapshot) {
		t.Fatal("the original command's result is not the recorded receipt", err)
	}
	if _, err := offJournal.originalRecoverableAttempt(ctx, rebuilt); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("the rebuilt command was bound after the row resolved", err)
	}
	foreign := append([]risk.Counter(nil), snapshot...)
	foreign[0].Value = 2
	if err := offJournal.state.retainRecorded(ctx, sequence, recorded, foreign); !errors.Is(err, risk.ErrInvalidCounterResult) {
		t.Fatal("a different snapshot overwrote the committed row", err)
	}
	wrong := recorded
	wrong.Fingerprint = strings.Repeat("c", 64)
	if err := offJournal.state.retainRecorded(ctx, sequence, wrong, snapshot); !errors.Is(err, risk.ErrInvalidCounterResult) {
		t.Fatal("a foreign fingerprint was retained", err)
	}
}

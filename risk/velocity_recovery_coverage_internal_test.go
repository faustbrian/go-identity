package risk

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func recoveryBindings() (VelocityLeaseBinding, VelocityHistoryBinding) {
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	lease := VelocityLeaseBinding{Tenant: "tenant", Namespace: [32]byte{1}, Epoch: [16]byte{2}, Owner: [16]byte{3}, Generation: 1, ExpiresAt: now.Add(time.Minute)}
	history := VelocityHistoryBinding{ID: strings.Repeat("A", 43), Position: 1, Tenant: lease.Tenant, Namespace: lease.Namespace, Attempt: [32]byte{4}, Fingerprint: strings.Repeat("b", 64), Operation: "identity.profile.get", Phase: BeforeReturn, PolicyVersion: 1, PreparedAt: now, RecordedAt: now, Window: 5 * time.Minute, Limit: 10, Outcome: VelocityHistoryCommitted,
		Targets:  []CounterTarget{{Dimension: TenantDimension, Keys: []CounterKey{{Version: 1, Encoded: "retained-key"}}}},
		Snapshot: []Counter{{Kind: string(TenantDimension), Value: 1, ObservedAt: now, WindowStartedAt: now, WindowExpiresAt: now.Add(5 * time.Minute)}}}
	return lease, history
}

// A velocity history binding is valid only with a canonical record ID and
// lowercase fingerprint, distinct keyed targets with descending key
// versions, and one snapshot counter per target.
func TestVelocityHistoryBindingRefusesEachMalformedPart(t *testing.T) {
	lease, base := recoveryBindings()
	if !validVelocityHistory(lease, base) {
		t.Fatal("fixture: the history binding is not valid")
	}
	rows := map[string]func(*VelocityHistoryBinding){
		"short record id":       func(b *VelocityHistoryBinding) { b.ID = strings.Repeat("A", 42) },
		"short fingerprint":     func(b *VelocityHistoryBinding) { b.Fingerprint = strings.Repeat("b", 63) },
		"uppercase fingerprint": func(b *VelocityHistoryBinding) { b.Fingerprint = strings.Repeat("B", 64) },
		"repeated target":       func(b *VelocityHistoryBinding) { b.Targets = append(b.Targets, b.Targets[0]) },
		"unversioned key":       func(b *VelocityHistoryBinding) { b.Targets[0].Keys[0].Version = 0 },
		"ascending key versions": func(b *VelocityHistoryBinding) {
			b.Targets[0].Keys = append(b.Targets[0].Keys, CounterKey{Version: 2, Encoded: "newer"})
		},
		"missing snapshot":      func(b *VelocityHistoryBinding) { b.Snapshot = nil },
		"foreign snapshot kind": func(b *VelocityHistoryBinding) { b.Snapshot[0].Kind = "other" },
	}
	for name, edit := range rows {
		_, b := recoveryBindings()
		edit(&b)
		if validVelocityHistory(lease, b) {
			t.Error("history with a", name, "accepted")
		}
	}
}

// Check refuses a lease the verifier did not issue before any callback, and
// the lease check refuses a zero lease.
func TestVelocityJournalCheckRefusesForeignLease(t *testing.T) {
	_, verifier, _, _ := NewVelocityRecoveryAuthorities()
	if err := verifier.Check(context.Background(), VelocityLease{}); !errors.Is(err, ErrInvalidVelocityRecovery) {
		t.Fatal("a zero lease was checked", err)
	}
	if err := checkVelocityLease(context.Background(), VelocityLease{}); !errors.Is(err, ErrInvalidVelocityRecovery) {
		t.Fatal("the lease check accepted a zero lease", err)
	}
	journal, verifier, _, _ := NewVelocityRecoveryAuthorities()
	lb, _ := recoveryBindings()
	lease, err := journal.Lease(lb, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Check(context.Background(), lease); err != nil {
		t.Fatal("the issued lease was refused", err)
	}
}

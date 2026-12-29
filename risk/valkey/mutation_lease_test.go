package valkey

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
)

// A renewed lease replaces the fence its predecessor installed when both
// belong to the same tenant and namespace.
func TestOwnedRecoveryFenceRenewsFromItsPredecessor(t *testing.T) {
	layout, _, lease, history, journal, reader, native, _ := ownedHistoryFixture(t)
	facts, err := reader.History(context.Background(), lease, history)
	if err != nil {
		t.Fatal(err)
	}
	db := newScriptDB()
	db.now = facts.PreparedAt.UnixMicro()
	transport, _ := nativeFixture(t, func(request []string) string {
		n, err := strconv.Atoi(request[2])
		if err != nil {
			return "-invalid\r\n"
		}
		reply, err := db.executeScript(request[1], request[3:3+n], request[3+n:])
		if err != nil {
			return "-invalid\r\n"
		}
		return nativeArray(reply)
	})
	owner, err := newOwnedRecovery(layout, transport, native)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.fence(context.Background(), lease, risk.VelocityLease{}); err != nil {
		t.Fatal("the first fence failed", err)
	}
	lb, err := reader.Lease(lease)
	if err != nil {
		t.Fatal(err)
	}
	// A second later the renewal may extend the expiry by that second and
	// still fit the script's 60-second lease window.
	db.now += time.Second.Microseconds()
	lb.ExpiresAt = lb.ExpiresAt.Add(time.Second)
	renewed, err := journal.Lease(lb, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.fence(context.Background(), renewed, lease); err != nil {
		t.Fatal("a renewed lease could not replace its predecessor's fence", err)
	}
	// The renewal installed the renewed marker; returning early without
	// fencing would leave the predecessor's.
	marker, err := ownedRecoveryMarker(lb)
	if err != nil {
		t.Fatal(err)
	}
	key := "irv2:{" + layout.digest("identity-risk-valkey-slot-v1", lb.Tenant) + "}:health"
	if db.strings[key] != marker {
		t.Fatal("the renewal did not install the renewed fence")
	}
}

// confirmedChain confirms f's chain and returns the owner, its current chain,
// a coordinator over the owner's policy and keys, and the count of primary
// eligibility proofs run since it returned.
func confirmedChain(t *testing.T, f *confirmationFixture) (VelocityRecovery, velocity.CurrentChain, risk.CounterCoordinator, *atomic.Int32) {
	t.Helper()
	owner := VelocityRecovery{state: &f.owner}
	ack, err := owner.Confirm(t.Context(), f.lease, f.closure, f.publication, f.confirmation)
	if err != nil {
		t.Fatal(err)
	}
	proofs := new(atomic.Int32)
	eligible, err := f.journal.AcknowledgeEligibility(t.Context(), f.lease, f.closure, f.publication, f.confirmation, ack, func(context.Context) error { proofs.Add(1); return nil })
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: f.owner.layout.policy, Keys: f.owner.layout.keys, Store: unusedStore{}, Clock: func() time.Time { return time.UnixMicro(f.db.now) }, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	proofs.Store(0)
	return owner, velocity.CurrentChain{Lease: f.lease, Closure: f.closure, Publication: f.publication, Confirmation: f.confirmation, Native: ack, Eligibility: eligible}, coordinator, proofs
}

func sentRequests(f *confirmationFixture) int {
	f.wire.mu.Lock()
	defer f.wire.mu.Unlock()
	return len(f.wire.requests)
}

// currentProofs is the eligibility proofs velocity.Current runs to find the
// current chain; a crossing refused at the lease check runs no other.
const currentProofs = 1

// Pending recovery refuses a command of another tenant than the current
// lease's at its lease check: before the core's own proofs and journal
// check, and before any native IO, even though the policy prepared it.
func TestPendingRecoveryRefusesAnotherTenantsCommandBeforeIO(t *testing.T) {
	f := newConfirmationFixture(t, 1)
	owner, chain, coordinator, proofs := confirmedChain(t, f)
	command := prepareFixture(t, coordinator, "another-tenant", "tenant-crossing", "192.0.2.1")
	var retained [][]risk.Counter
	exact := 0
	journal := bindRecordedJournal(t, f, chain, command, command.Bindings(), &exact, &retained)
	before := sentRequests(f)
	proofs.Store(0)
	if result, err := owner.RecoverPendingCounter(t.Context(), journal, command); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || result != (risk.CounterResult{}) || sentRequests(f) != before || proofs.Load() != currentProofs {
		t.Fatal("pending recovery crossed a tenant or went past its current proof", err, proofs.Load())
	}
}

// The owned crossing refuses a lease of another deployment namespace than
// its own before any native IO.
func TestOwnedCrossingRefusesAnotherNamespacesLeaseBeforeIO(t *testing.T) {
	f := newConfirmationFixture(t, 1)
	_, chain, coordinator, _ := confirmedChain(t, f)
	command := prepareFixture(t, coordinator, "tenant", "namespace-crossing", "192.0.2.1")
	other, err := risk.NewVelocityReplayIdentity("another-namespace", f.owner.layout.secret)
	if err != nil {
		t.Fatal(err)
	}
	wrong := f.owner
	wrong.layout.replay = other
	before := sentRequests(f)
	if result, err := wrong.mutateCurrent(t.Context(), command, chain.Lease, chain.Closure, chain.Publication, chain.Confirmation, chain.Native, chain.Eligibility); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || result != (risk.CounterResult{}) || sentRequests(f) != before {
		t.Fatal("the owned crossing accepted another namespace's lease", err)
	}
}

// The current check's second eligibility proof, after the native read,
// reports its own failure: a cancellation there is the caller's
// cancellation, not a generic loss of authority.
func TestCurrentCheckReportsAPostReadCancellation(t *testing.T) {
	f := newConfirmationFixture(t, 1)
	owner := VelocityRecovery{state: &f.owner}
	ack, err := owner.Confirm(t.Context(), f.lease, f.closure, f.publication, f.confirmation)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	eligible, err := f.journal.AcknowledgeEligibility(t.Context(), f.lease, f.closure, f.publication, f.confirmation, ack, func(context.Context) error {
		if calls.Add(1) == 2 {
			return context.Canceled
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	calls.Store(0)
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: f.owner.layout.policy, Keys: f.owner.layout.keys, Store: unusedStore{}, Clock: func() time.Time { return time.UnixMicro(f.db.now) }, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	command := prepareFixture(t, coordinator, "tenant", "post-read-cancellation", "192.0.2.1")
	before := sentRequests(f)
	err = f.owner.checkCurrent(t.Context(), command, f.lease, f.closure, f.publication, f.confirmation, ack, eligible)
	if !errors.Is(err, context.Canceled) || calls.Load() != 2 || sentRequests(f) == before {
		t.Fatal("the post-read eligibility failure was not reported as its cancellation", err, calls.Load())
	}
}

// Pending recovery refuses a current lease of another deployment namespace
// than its own at its lease check, before the core's proofs or native IO.
func TestPendingRecoveryRefusesAnotherNamespacesLeaseBeforeIO(t *testing.T) {
	f := newConfirmationFixture(t, 1)
	_, chain, coordinator, proofs := confirmedChain(t, f)
	command := prepareFixture(t, coordinator, "tenant", "namespace-pending", "192.0.2.1")
	var retained [][]risk.Counter
	exact := 0
	journal := bindRecordedJournal(t, f, chain, command, command.Bindings(), &exact, &retained)
	other, err := risk.NewVelocityReplayIdentity("another-namespace", f.owner.layout.secret)
	if err != nil {
		t.Fatal(err)
	}
	wrong := f.owner
	wrong.layout.replay = other
	before := sentRequests(f)
	proofs.Store(0)
	if result, err := (VelocityRecovery{state: &wrong}).RecoverPendingCounter(t.Context(), journal, command); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || result != (risk.CounterResult{}) || sentRequests(f) != before || proofs.Load() != currentProofs {
		t.Fatal("pending recovery accepted another namespace's lease or went past its current proof", err, proofs.Load())
	}
}

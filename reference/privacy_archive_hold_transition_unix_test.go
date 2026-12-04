//go:build darwin || linux

package reference

import (
	"errors"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyArchiveHoldTransitionRequiresExactPredecessor(t *testing.T) {
	writer, other, directory := privacyArchiveHoldFenceTestStores(t)
	tenant := identity.TenantID(privacyArchiveHoldFenceTenantA)
	subject := identity.UserID(privacyArchiveHoldFenceSubjectA)
	gate, err := writer.erasureHoldGate(t.Context(), tenant, subject, 1)
	if err != nil {
		t.Fatal(err)
	}
	assertState := func(s *privacyArchiveFileStore, version uint64, held bool) {
		t.Helper()
		state, err := readPrivacyArchiveHoldState(s.root, gate)
		if err != nil || state != (privacyArchiveHoldState{version: version, held: held}) {
			t.Fatalf("hold state = %+v, %v; want version %d held=%t", state, err, version, held)
		}
	}
	for _, missing := range []struct {
		prior uint64
		held  bool
	}{{1, false}, {2, true}, {0, true}, {^uint64(0), true}} {
		if err := other.advanceErasureHold(t.Context(), tenant, subject, missing.prior, missing.held); !errors.Is(err, errPrivacyArchiveHoldFence) {
			t.Fatalf("missing fence accepted transition from %+v: %v", missing, err)
		}
		if _, err := readPrivacyArchiveHoldState(writer.root, gate); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("denied transition created authoritative hold state", err)
		}
	}
	if err := writer.advanceErasureHold(t.Context(), tenant, subject, 1, true); err != nil {
		t.Fatal("place the first hold", err)
	}
	assertState(other, 2, true)
	if err := other.advanceErasureHold(t.Context(), tenant, subject, 1, true); err != nil {
		t.Fatal("recover the exact first placement", err)
	}
	for _, wrong := range []struct {
		prior uint64
		held  bool
	}{{1, false}, {2, true}, {3, false}, {9, false}} {
		if err := other.advanceErasureHold(t.Context(), tenant, subject, wrong.prior, wrong.held); !errors.Is(err, errPrivacyArchiveHoldFence) {
			t.Fatalf("held fence accepted wrong predecessor %+v: %v", wrong, err)
		}
		assertState(writer, 2, true)
	}
	if err := other.advanceErasureHold(t.Context(), tenant, subject, 2, false); err != nil {
		t.Fatal("release the exact held predecessor", err)
	}
	reopened := privacyArchiveHoldFenceTestOpen(t, directory)
	assertState(reopened, 3, false)
	if err := reopened.advanceErasureHold(t.Context(), tenant, subject, 2, false); err != nil {
		t.Fatal("recover an already durable release", err)
	}
	if err := writer.advanceErasureHold(t.Context(), tenant, subject, 3, true); err != nil {
		t.Fatal("place the next hold", err)
	}
	if err := reopened.advanceErasureHold(t.Context(), tenant, subject, 2, false); !errors.Is(err, errPrivacyArchiveHoldFence) {
		t.Fatal("delayed release reopened a newer hold", err)
	}
	assertState(other, 4, true)
}

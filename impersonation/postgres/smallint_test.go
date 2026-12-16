package impersonationpostgres

import (
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

func TestVersionArgumentNeverWrapsIntoAValidVersion(t *testing.T) {
	for version, want := range map[uint64]int16{0: 0, 1: 1, 34: 34, math.MaxInt16: math.MaxInt16, math.MaxInt16 + 1: -1, math.MaxUint16 + 2: -1, math.MaxUint64: -1} {
		if got := versionArgument(version); got != want {
			t.Fatalf("versionArgument(%d) = %d, want %d", version, got, want)
		}
	}
}

func TestCountArgumentNeverWrapsIntoAValidCount(t *testing.T) {
	for count, want := range map[int]int16{0: 0, 32: 32, math.MaxInt16: math.MaxInt16, -1: -1, math.MaxInt16 + 1: -1, math.MaxUint16 + 1: -1} {
		if got := countArgument(count); got != want {
			t.Fatalf("countArgument(%d) = %d, want %d", count, got, want)
		}
	}
}

func TestStoredVersionRejectsNegativeColumns(t *testing.T) {
	if got, err := storedVersion(34); err != nil || got != 34 {
		t.Fatalf("storedVersion(34) = %d, %v", got, err)
	}
	if got, err := storedVersion(-1); got != 0 || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatalf("storedVersion(-1) = %d, %v", got, err)
	}
	if status, version, ok := observedVersion(impersonation.StatusActive, -1); ok || status != "" || version != 0 {
		t.Fatal("a corrupt stored version projected a status")
	}
	if status, version, ok := observedVersion(impersonation.StatusActive, 4); !ok || status != impersonation.StatusActive || version != 4 {
		t.Fatal("a valid stored version was not projected")
	}
}

func TestApprovalsVersionRejectsNegativeRequirements(t *testing.T) {
	if got, ok := approvalsVersion(32); !ok || got != 32 {
		t.Fatalf("approvalsVersion(32) = %d, %v", got, ok)
	}
	if _, ok := approvalsVersion(-1); ok {
		t.Fatal("a negative approval requirement became a version")
	}
	policy, err := impersonation.NewPolicyWithQuorum("policy", 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	if got := policyApprovals(policy); got != 32 {
		t.Fatalf("policyApprovals = %d, want 32", got)
	}
}

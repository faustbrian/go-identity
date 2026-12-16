package scimhttp

import (
	"math"
	"testing"
)

func TestNetworkByteLimitAdmitsNoBodyWhenItCannotFit(t *testing.T) {
	for limit, want := range map[uint64]int{1024: 1024, 1 << 20: 1 << 20, math.MaxInt32: math.MaxInt32, math.MaxInt32 + 1: 0, math.MaxUint64: 0} {
		if got := networkByteLimit(limit); got != want {
			t.Fatalf("networkByteLimit(%d) = %d, want %d", limit, got, want)
		}
	}
}

func TestSerializedByteLimitRejectsNegativeLimits(t *testing.T) {
	for limit, want := range map[int]uint64{0: 0, 16384: 16384, -1: 0} {
		if got := unsignedByteLimit(limit); got != want {
			t.Fatalf("unsignedByteLimit(%d) = %d, want %d", limit, got, want)
		}
	}
}

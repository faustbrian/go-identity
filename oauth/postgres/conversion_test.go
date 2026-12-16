package postgres

import (
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestFrameLength16RejectsLengthsOutsideUint16(t *testing.T) {
	if got, err := frameLength16(math.MaxUint16); err != nil || got != math.MaxUint16 {
		t.Fatalf("frameLength16(max) = %d, %v", got, err)
	}
	for _, length := range []int{-1, math.MaxUint16 + 1} {
		if got, err := frameLength16(length); got != 0 || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatalf("frameLength16(%d) = %d, %v", length, got, err)
		}
	}
}

func TestGenerationArgumentNeverWrapsIntoAValidGeneration(t *testing.T) {
	for generation, want := range map[uint64]int64{1: 1, math.MaxInt64: math.MaxInt64, math.MaxInt64 + 1: -1, math.MaxUint64: -1} {
		if got := generationArgument(generation); got != want {
			t.Fatalf("generationArgument(%d) = %d, want %d", generation, got, want)
		}
	}
}

func TestTokenByteLimitAdmitsNothingForANegativeLimit(t *testing.T) {
	if got := tokenByteLimit(16 << 10); got != 16<<10 {
		t.Fatalf("tokenByteLimit(16 KiB) = %d", got)
	}
	if got := tokenByteLimit(-1); got != 0 {
		t.Fatalf("tokenByteLimit(-1) = %d, want 0", got)
	}
}

func TestBoundedUint16RejectsCountsOutsideUint16(t *testing.T) {
	if got, err := boundedUint16(32); err != nil || got != 32 {
		t.Fatalf("boundedUint16(32) = %d, %v", got, err)
	}
	for _, value := range []int{-1, math.MaxUint16 + 1} {
		if got, err := boundedUint16(value); got != 0 || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatalf("boundedUint16(%d) = %d, %v", value, got, err)
		}
	}
}

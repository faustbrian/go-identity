package postgres

import (
	"math"

	identity "github.com/faustbrian/go-identity"
)

// frameLength returns the uint32 length prefix used by HMAC and digest frames.
func frameLength(length int) uint32 {
	// #nosec G115 -- framed values are validated identifiers, fixed-size
	// secrets, configured URLs, tokens bounded by MaxTokenBytes or frames built
	// from them; every one is far below 4 GiB.
	return uint32(length)
}

// frameLength16 returns a uint16 length prefix, failing closed as invalid
// input when the value does not fit.
func frameLength16(length int) (uint16, error) {
	if length < 0 || length > math.MaxUint16 {
		return 0, identity.InvalidInputError{Field: "oauth_frame"}
	}
	return uint16(length), nil
}

// generationArgument converts a cascade generation to its bigint argument.
// Every generation column is CHECK-constrained positive, so an out-of-range
// value becomes -1, which matches no row and is rejected on insert.
func generationArgument(generation uint64) int64 {
	if generation > math.MaxInt64 {
		return -1
	}
	return int64(generation)
}

// tokenByteLimit returns a profile's token size limit for comparisons with
// unsigned sizes. Validated profiles bound it to 256 B..16 KiB; a negative
// limit admits nothing.
func tokenByteLimit(maxTokenBytes int) uint64 {
	if maxTokenBytes < 0 {
		return 0
	}
	return uint64(maxTokenBytes)
}

// boundedUint16 converts a bounded page count to uint16, failing closed as
// unavailable outside that range.
func boundedUint16(value int) (uint16, error) {
	if value < 0 || value > math.MaxUint16 {
		return 0, identity.UnavailableError{}
	}
	return uint16(value), nil
}

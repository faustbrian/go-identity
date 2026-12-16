package scimhttp

import "math"

// networkByteLimit converts a network byte limit for comparison with int
// sizes. Network limits are validated to at most 1 MiB; anything that does
// not fit returns 0, which admits no body.
func networkByteLimit(limit uint64) int {
	if limit > math.MaxInt32 {
		return 0
	}
	return int(limit)
}

// unsignedByteLimit converts a configured body or response limit to uint64.
// A negative limit returns 0, which admits nothing and which the canonical
// operation rejects as invalid configuration.
func unsignedByteLimit(limit int) uint64 {
	if limit < 0 {
		return 0
	}
	return uint64(limit)
}

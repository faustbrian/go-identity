package impersonationpostgres

import (
	"math"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

// unmatchedSmallint is the argument for a version or approval count outside
// smallint range. Every such column is non-negative and CHECK-constrained,
// so -1 matches no stored row and is rejected on insert: the statement fails
// closed instead of wrapping to a different, valid value. Statements must
// compare or store these arguments directly. Arithmetic such as
// $n::smallint+2 can turn -1 into a valid version, so any such statement
// must also bind the same value through a direct comparison.
const unmatchedSmallint int16 = -1

// versionArgument converts a grant version to its smallint column argument.
func versionArgument(version uint64) int16 {
	if version > math.MaxInt16 {
		return unmatchedSmallint
	}
	return int16(version)
}

// countArgument converts an approval requirement or count to its smallint
// column argument.
func countArgument(count int) int16 {
	if count < 0 || count > math.MaxInt16 {
		return unmatchedSmallint
	}
	return int16(count)
}

// storedVersion converts a scanned smallint version. A negative stored value
// is corrupt and fails closed as unavailable.
func storedVersion(version int16) (uint64, error) {
	if version < 0 {
		return 0, identity.UnavailableError{}
	}
	return uint64(version), nil
}

// approvalsVersion returns an approval requirement as a version number. A
// negative requirement is invalid and reports false.
func approvalsVersion(count int) (uint64, bool) {
	if count < 0 {
		return 0, false
	}
	return uint64(count), true
}

// policyApprovals returns a policy's required approvals as a version number.
func policyApprovals(policy impersonation.Policy) uint64 {
	// #nosec G115 -- impersonation.Policy constructors bound RequiredApprovals to 0..32.
	return uint64(policy.RequiredApprovals())
}

package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// Expiry cleanup retains exactly the native revoke projection: digest custody,
// ownership, absolute expiry and replacement lineage never move or disappear.
// The caller fences the unchanged original canonical row in the same Work.
// retainedUntil, when non-zero, is the retained revision's verification
// cutoff: a key stored at that revision can never verify after it, so it
// expires there even when its own deadline is later.
func expiredTombstone(record apikey.Record, profile apikey.Configuration, tenant identity.TenantID, cutoff, retainedUntil time.Time) (apikey.Record, bool, error) {
	if record.Validate(profile) != nil || record.Owner.Spec().TenantID != tenant || !exactTime(cutoff) {
		return apikey.Record{}, false, apikey.ErrInvalid
	}
	expires := record.ExpiresAt
	if !retainedUntil.IsZero() && (expires.IsZero() || retainedUntil.Before(expires)) {
		expires = retainedUntil
	}
	if record.Status != apikey.KeyActive || expires.IsZero() || expires.After(cutoff) {
		return record, false, nil
	}
	if record.Version == ^uint64(0) || record.AuthorityVersion == ^uint64(0) || record.RootVersion == ^uint64(0) {
		return apikey.Record{}, false, apikey.ErrDenied
	}
	out := record
	out.Version++
	out.AuthorityVersion++
	out.RootVersion++
	out.Status, out.Grant = apikey.KeyRevoked, []string{}
	return out, true, nil
}

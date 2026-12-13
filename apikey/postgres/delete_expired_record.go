package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// Expiry cleanup retains exactly the native revoke projection: digest custody,
// ownership, absolute expiry and replacement lineage never move or disappear.
// The caller fences the unchanged original canonical row in the same Work.
func expiredTombstone(record apikey.Record, profile apikey.Configuration, tenant identity.TenantID, cutoff time.Time) (apikey.Record, bool, error) {
	if record.Validate(profile) != nil || record.Owner.Spec().TenantID != tenant || !exactTime(cutoff) {
		return apikey.Record{}, false, apikey.ErrInvalid
	}
	if record.Status != apikey.KeyActive || record.ExpiresAt.IsZero() || record.ExpiresAt.After(cutoff) {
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

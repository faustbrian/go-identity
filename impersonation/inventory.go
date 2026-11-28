package impersonation

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// GrantInventoryPage is an administrator's bounded primary observation, not
// authorization or a snapshot stable across pages. The caller owns the
// entries and child metadata. NextCursor is opaque; an empty value ends the
// listing. Pass it only to the same authorized inventory query.
type GrantInventoryPage struct {
	Entries    []GrantInventoryEntry
	NextCursor string
}

// GrantInventoryEntry omits reasons, approvals, proof and credential material.
// GrantExpiresAt is the original grant deadline; an activated child has its
// own deadline. Natural expiry can change Status without changing Version.
type GrantInventoryEntry struct {
	GrantID        GrantID
	ActorID        identity.UserID
	TargetID       identity.UserID
	Status         Status
	Version        uint64
	RequestedAt    time.Time
	GrantExpiresAt time.Time
	Child          *DerivedSessionMetadata
}

// DerivedSessionMetadata is the lifecycle interval of the child attached to
// its grant, including when that child is no longer usable. It cannot identify
// usable credentials, resume the original session or replace online checks.
type DerivedSessionMetadata struct {
	StartedAt time.Time
	ExpiresAt time.Time
}

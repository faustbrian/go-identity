package identity

import (
	"errors"
	"fmt"
	"io"
)

// DirectorySourceID identifies a configured external directory, not an actor
// or an authority token. It is compared exactly within a tenant.
type DirectorySourceID string

// DirectoryExternalID is an opaque identifier assigned by one directory. A
// consumer must not infer the canonical UserID or membership from its spelling.
type DirectoryExternalID string

// DirectoryUserSourceState states what the verified directory reported. It is
// independent of User.Status and can never make a locally blocked user active.
type DirectoryUserSourceState uint8

const (
	// DirectoryUserSourcePresent reports a live source mapping.
	DirectoryUserSourcePresent DirectoryUserSourceState = 1
	// DirectoryUserSourceTombstone preserves a terminal source mapping.
	DirectoryUserSourceTombstone DirectoryUserSourceState = 2
)

// DirectoryUserImportSnapshot binds one exact source key to a canonical user.
// SourceVersion orders snapshots only for that key. It is not the local user,
// credential, or membership version. The native owner must apply its injected
// canonical-ID policy and authorize the selected source and actor separately.
type DirectoryUserImportSnapshot struct {
	TenantID      TenantID
	SourceID      DirectorySourceID
	ExternalID    DirectoryExternalID
	UserID        UserID
	SourceVersion uint64
	State         DirectoryUserSourceState
}

// Validate checks the source shape without normalizing any identifier or
// interpreting the snapshot as authentication or authorization evidence.
func (s DirectoryUserImportSnapshot) Validate() error {
	if !validDirectoryID(string(s.TenantID)) || !validDirectoryID(string(s.SourceID)) ||
		!validDirectoryID(string(s.ExternalID)) || !validDirectoryID(string(s.UserID)) ||
		s.SourceVersion == 0 || s.State != DirectoryUserSourcePresent && s.State != DirectoryUserSourceTombstone {
		return InvalidInputError{Field: "directory_user_import_snapshot"}
	}
	return nil
}

// Format does not disclose external or canonical identity values in diagnostics.
func (DirectoryUserImportSnapshot) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.DirectoryUserImportSnapshot(redacted)")
}

// DirectoryUserImportDisposition describes a mapping transition only, not a
// user status change or the outcome of a transaction. Zero is invalid.
type DirectoryUserImportDisposition uint8

const (
	// DirectoryUserImportInsert reserves the first exact binding.
	DirectoryUserImportInsert DirectoryUserImportDisposition = iota + 1
	// DirectoryUserImportAdvance retains the binding at a newer source version.
	DirectoryUserImportAdvance
	// DirectoryUserImportUnchanged is an exact replay of the retained version.
	DirectoryUserImportUnchanged
)

var (
	// ErrDirectoryUserImportConflict denies a remapped key or changed snapshot
	// at the same version, without disclosing the retained mapping.
	ErrDirectoryUserImportConflict = errors.New("identity: directory user import conflict")
	// ErrDirectoryUserImportStale denies a source version older than the owner.
	ErrDirectoryUserImportStale = errors.New("identity: directory user import stale")
	// ErrDirectoryUserImportTerminal denies reactivation of a tombstoned mapping.
	ErrDirectoryUserImportTerminal = errors.New("identity: directory user import terminal")
)

// PlanDirectoryUserImport compares incoming with a snapshot read by the native
// owner. A nil current snapshot means no mapping exists in the exact source
// scope. Storage must still enforce uniqueness in both directions and apply
// this decision in the same Work as the current authority and user mutation.
// A tombstone may be recorded or advanced but may never become present again.
func PlanDirectoryUserImport(current *DirectoryUserImportSnapshot, incoming DirectoryUserImportSnapshot) (DirectoryUserImportDisposition, error) {
	if err := incoming.Validate(); err != nil {
		return 0, err
	}
	if current == nil {
		return DirectoryUserImportInsert, nil
	}
	if err := current.Validate(); err != nil {
		return 0, err
	}
	if current.TenantID != incoming.TenantID || current.SourceID != incoming.SourceID ||
		current.ExternalID != incoming.ExternalID || current.UserID != incoming.UserID {
		return 0, ErrDirectoryUserImportConflict
	}
	if incoming.SourceVersion < current.SourceVersion {
		return 0, ErrDirectoryUserImportStale
	}
	if incoming.SourceVersion == current.SourceVersion {
		if incoming.State != current.State {
			return 0, ErrDirectoryUserImportConflict
		}
		return DirectoryUserImportUnchanged, nil
	}
	if current.State == DirectoryUserSourceTombstone && incoming.State == DirectoryUserSourcePresent {
		return 0, ErrDirectoryUserImportTerminal
	}
	return DirectoryUserImportAdvance, nil
}

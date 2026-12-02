package identity

import (
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
)

const (
	// DirectoryUserImportOperation is the identity-owned source mapping import.
	DirectoryUserImportOperation = "identity.directory.user-import"
	// DirectoryUserImportSchema identifies the exact version-one import shape.
	DirectoryUserImportSchema = "identity.directory.user-import.v1"
)

// DirectoryUserImportAuthority names the exact authority versions to fence in
// the native owner's transaction. Positive values are structural expectations,
// not authentication, authorization or evidence that these versions are current.
type DirectoryUserImportAuthority struct {
	GlobalID             string
	ActorPolicyNamespace string
	GlobalVersion        uint64
	TenantVersion        uint64
	ActorVersion         uint64
}

// DirectoryUserImportCommand binds a verified source snapshot to an exact
// canonical user and service account. Binding.RecordID is Snapshot.SourceID,
// never its opaque external key. The native owner must apply canonical-ID
// policy, authorize the source and actor, fence authority, and enforce mapping
// uniqueness atomically. Import cannot activate an existing local user or
// replace the lifecycle owner. Construction establishes none of that authority.
type DirectoryUserImportCommand struct {
	Binding   CommandBinding
	Snapshot  DirectoryUserImportSnapshot
	Authority DirectoryUserImportAuthority
	// ExpectedUserVersion is zero for a fresh local user and otherwise
	// compares the retained user version without changing it.
	ExpectedUserVersion uint64
}

// NewDirectoryUserImportCommand validates and freezes structural import input.
// It performs no I/O, authorization, proof verification or lifecycle transition.
// Invalid input returns a redacted InvalidInputError; inputs must not be mutated
// concurrently with construction. Every member is a value; no aliases survive.
func NewDirectoryUserImportCommand(spec DirectoryUserImportCommand) (Command, error) {
	if !validDirectoryUserImportBinding(spec.Binding) || spec.Snapshot.Validate() != nil ||
		spec.Binding.TenantID != spec.Snapshot.TenantID || spec.Binding.UserID != spec.Snapshot.UserID ||
		spec.Binding.RecordID != string(spec.Snapshot.SourceID) || !validDirectoryID(spec.Authority.GlobalID) ||
		!validDirectoryID(spec.Authority.ActorPolicyNamespace) ||
		spec.Authority.GlobalVersion == 0 || spec.Authority.TenantVersion == 0 || spec.Authority.ActorVersion == 0 {
		return Command{}, InvalidInputError{Field: "directory_user_import_command"}
	}
	return Command{directoryUserImport: &spec}, nil
}

// ImportDirectoryUser returns a value copy only for the closed import variant.
// The projection is sensitive trusted-adapter input, never public diagnostics,
// authentication or authority. Copies of Command are safe for concurrent reads.
func (c Command) ImportDirectoryUser() (DirectoryUserImportCommand, bool) {
	if c.directoryUserImport == nil || c.create != nil || c.update != nil || c.profile != nil || c.status != nil ||
		c.unlink != nil || c.link != nil || c.accountCounters != nil || c.linkPreparation != nil ||
		c.unlinkPreparation != nil || c.identifier != nil || c.identifierProof != nil || c.feature != nil ||
		c.privacy != nil || c.privacyProof != nil {
		return DirectoryUserImportCommand{}, false
	}
	return *c.directoryUserImport, true
}

// Format prevents source keys and authority expectations leaking in diagnostics.
func (DirectoryUserImportCommand) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.DirectoryUserImportCommand(redacted)")
}

func validDirectoryUserImportBinding(b CommandBinding) bool {
	return validCommandBinding(b) && b.OperationID == DirectoryUserImportOperation &&
		b.SchemaID == DirectoryUserImportSchema && b.SchemaVersion == 1 &&
		b.ActorKind == authorization.SubjectServiceAccount
}

// DirectoryUserImportReceipt records source ordering separately from local user
// versions. It contains neither an external key nor authority. Present requires
// an already active local user; tombstone requires a deleted/anonymized user.
// Neither state authorizes changing local status. Treat retained receipts as
// immutable; only CommandResult.Validate establishes their structural shape.
type DirectoryUserImportReceipt struct {
	SourceVersion uint64
	State         DirectoryUserSourceState
	Disposition   DirectoryUserImportDisposition
}

func validDirectoryUserImportResult(r CommandResult) bool {
	if !validDirectoryUserImportBinding(r.Binding) || r.Profile != nil || r.Revocation != nil ||
		r.Unlink != nil || r.Link != nil || r.Identifier != nil || r.Feature != nil ||
		r.PrivacyExport != nil || r.Cascade != nil {
		return false
	}
	switch r.Outcome {
	case CommitOutcomeCommitted:
		p := r.DirectoryUserImport
		if p == nil || r.RetryAfter != 0 || r.User.Validate(r.Binding.TenantID) != nil ||
			r.User.ID != r.Binding.UserID || !validDirectoryID(r.AuditEventID) || p.SourceVersion == 0 ||
			p.Disposition < DirectoryUserImportInsert || p.Disposition > DirectoryUserImportUnchanged {
			return false
		}
		switch p.State {
		case DirectoryUserSourcePresent:
			if r.User.Status != StatusActive {
				return false
			}
		case DirectoryUserSourceTombstone:
			if r.User.Status != StatusDeleted && r.User.Status != StatusAnonymized {
				return false
			}
		default:
			return false
		}
		// SI-01 source ordering never advances or restores the local lifecycle.
		// Only first local insertion starts at one; existing users stay unchanged.
		if r.ExpectedVersion == 0 {
			return p.Disposition == DirectoryUserImportInsert && r.User.Version == 1
		}
		return p.Disposition != DirectoryUserImportInsert && r.User.Version == r.ExpectedVersion
	case CommitOutcomeNotCommitted, CommitOutcomeUnknown, CommitOutcomeConflict:
		return r.DirectoryUserImport == nil && r.ExpectedVersion == 0 && r.User == (User{}) && r.AuditEventID == "" && r.RetryAfter == 0
	case CommitOutcomeInProgress:
		return r.DirectoryUserImport == nil && r.ExpectedVersion == 0 && r.User == (User{}) && r.AuditEventID == "" && r.RetryAfter > 0 && r.RetryAfter <= time.Minute
	default:
		return false
	}
}

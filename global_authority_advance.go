package identity

import (
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
)

const (
	// GlobalAuthorityAdvanceOperation is the closed deployment authority mutation.
	GlobalAuthorityAdvanceOperation = "identity.authority.global-advance"
	// GlobalAuthorityAdvanceSchema identifies the version-one command and receipt.
	GlobalAuthorityAdvanceSchema = "identity.authority.global-advance.v1"
)

// GlobalAuthorityAdvanceReason distinguishes a deployment logout from a
// compromise response. Issuer-signing compromise is owned separately.
type GlobalAuthorityAdvanceReason uint8

const (
	GlobalAuthorityLogout GlobalAuthorityAdvanceReason = iota + 1
	GlobalAuthorityCompromise
)

// GlobalAuthorityAdvanceCommandSpec targets exactly the deployment authority in
// Binding.RecordID. Binding.TenantID identifies the trusted control-plane
// journal partition, not a target tenant. UserID and AnonymousFlowID are absent.
// The durable owner must authorize the configured operator against that
// deployment, fence ExpectedVersion, and commit all required effects together.
type GlobalAuthorityAdvanceCommandSpec struct {
	Binding         CommandBinding
	ExpectedVersion uint64
	Reason          GlobalAuthorityAdvanceReason
	// ConsumerManifestSHA256 binds the exact configured cleanup snapshot
	// before reservation. It is not evidence that any consumer has run.
	ConsumerManifestSHA256 [32]byte
}

// NewGlobalAuthorityAdvanceCommand freezes structural input. A service-account
// binding is necessary but does not establish authentication or authorization.
// The constructor performs no reads or writes.
func NewGlobalAuthorityAdvanceCommand(spec GlobalAuthorityAdvanceCommandSpec) (Command, error) {
	if !validGlobalAuthorityAdvanceBinding(spec.Binding) || spec.ExpectedVersion == 0 || spec.ExpectedVersion == ^uint64(0) ||
		(spec.Reason != GlobalAuthorityLogout && spec.Reason != GlobalAuthorityCompromise) || spec.ConsumerManifestSHA256 == ([32]byte{}) {
		return Command{}, InvalidInputError{Field: "global_authority_advance"}
	}
	return Command{globalAuthorityAdvance: &spec}, nil
}

// GlobalAuthorityAdvance returns an owned projection solely for native
// execution. The caller cannot use this projection to grant authority.
func (c Command) GlobalAuthorityAdvance() (GlobalAuthorityAdvanceCommandSpec, bool) {
	if c.globalAuthorityAdvance == nil || c.create != nil || c.update != nil || c.profile != nil || c.status != nil ||
		c.unlink != nil || c.link != nil || c.accountCounters != nil || c.linkPreparation != nil || c.unlinkPreparation != nil ||
		c.identifier != nil || c.identifierProof != nil || c.feature != nil || c.privacy != nil || c.privacyProof != nil || c.directoryUserImport != nil {
		return GlobalAuthorityAdvanceCommandSpec{}, false
	}
	return *c.globalAuthorityAdvance, true
}

// Format withholds deployment and operator correlation from diagnostics.
func (GlobalAuthorityAdvanceCommandSpec) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.GlobalAuthorityAdvanceCommandSpec(redacted)")
}

func validGlobalAuthorityAdvanceBinding(b CommandBinding) bool {
	_, commandID := decodeID(string(b.CommandID))
	return commandID && b.OperationID == GlobalAuthorityAdvanceOperation && b.SchemaID == GlobalAuthorityAdvanceSchema && b.SchemaVersion == 1 &&
		b.ActorKind == authorization.SubjectServiceAccount && validDirectoryID(string(b.ActorID)) &&
		b.UserID == "" && b.AnonymousFlowID == "" && b.LinkMode == 0 && validDirectoryID(string(b.TenantID)) &&
		validDirectoryID(b.RecordID) && validDirectoryID(b.CorrelationID) && validDirectoryID(b.PolicyID) && b.PolicyVersion > 0
}

// GlobalAuthorityAdvanceReceipt reports the immutable committed deployment epoch
// change and pending cleanup admission, never cleanup or issuer-key completion.
// The native owner retains the exact consumer manifest for this cascade.
type GlobalAuthorityAdvanceReceipt struct {
	BeforeVersion   uint64
	AfterVersion    uint64
	CascadeID       CascadeID
	Generation      uint64
	Status          RevocationStatus
	ManifestVersion string
}

func validGlobalAuthorityAdvanceResult(r CommandResult) bool {
	if !validGlobalAuthorityAdvanceBinding(r.Binding) || r.User != (User{}) || r.ExpectedVersion != 0 ||
		r.Profile != nil || r.Revocation != nil || r.Unlink != nil || r.Link != nil || r.Identifier != nil || r.Feature != nil ||
		r.PrivacyExport != nil || r.Cascade != nil || r.DirectoryUserImport != nil {
		return false
	}
	p := r.GlobalAuthorityAdvance
	switch r.Outcome {
	case CommitOutcomeCommitted:
		if p == nil || r.RetryAfter != 0 || !validDirectoryID(r.AuditEventID) ||
			p.BeforeVersion == 0 || p.BeforeVersion == ^uint64(0) || p.AfterVersion != p.BeforeVersion+1 ||
			p.Generation != 1 || p.Status != RevocationPending || p.ManifestVersion != "identity-lifecycle-consumers-v1" {
			return false
		}
		_, err := ParseCascadeID(string(p.CascadeID))
		return err == nil
	case CommitOutcomeNotCommitted, CommitOutcomeUnknown, CommitOutcomeConflict:
		return p == nil && r.AuditEventID == "" && r.RetryAfter == 0
	case CommitOutcomeInProgress:
		return p == nil && r.AuditEventID == "" && r.RetryAfter > 0 && r.RetryAfter <= time.Minute
	default:
		return false
	}
}

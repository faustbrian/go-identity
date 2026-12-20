package email

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
)

// LifecycleCheckpointOperation selects one implemented email lifecycle profile.
type LifecycleCheckpointOperation string

// LifecycleCheckpointAnonymize retires the admitted subject's exact email set.
// Export and deletion are separate profiles, not aliases for anonymization.
const LifecycleCheckpointAnonymize LifecycleCheckpointOperation = "anonymize"

// LifecycleCheckpointDelete selects only the original pending deletion owner,
// never a prior anonymization command or identity closure authority.
const LifecycleCheckpointDelete LifecycleCheckpointOperation = "delete"

// LifecycleCheckpointCommand binds original admitted lifecycle metadata, not
// permission to read or erase addresses. SnapshotID is the original cascade ID;
// ExpectedVersion is its frozen post-admission user version. PolicyVersion and
// ContributorVersion must match the retention and email contract selected at
// admission. All fields are immutable across reconciliation and exact retries.
// The separate export operation uses ExportSnapshot and no cascade fields;
// see LifecycleCheckpointExport for its original request-policy binding.
type LifecycleCheckpointCommand struct {
	Operation          LifecycleCheckpointOperation
	TenantID           identity.TenantID
	SubjectID          identity.UserID
	SnapshotID         identity.CascadeID
	Generation         uint64
	CommandID          identity.CommandID
	ExpectedVersion    uint64
	PrivacyEpoch       uint64
	PolicyVersion      uint64
	ContributorVersion uint32
	// ExportSnapshot is used only by the separately selected export operation.
	// Its zero value leaves existing erasure serialization unchanged.
	ExportSnapshot identity.PrivacyExportSnapshotV1 `json:",omitzero"`
}

// InvalidLifecycleCheckpointError is a redacted pre-I/O shape failure.
type InvalidLifecycleCheckpointError struct{}

func (InvalidLifecycleCheckpointError) Error() string {
	return "identity.email: invalid lifecycle checkpoint"
}

// Validate checks the supported closed shape, never original owner authority.
func (c LifecycleCheckpointCommand) Validate() error {
	if c.Operation == LifecycleCheckpointExport {
		return c.validateExport()
	}
	invalid := InvalidLifecycleCheckpointError{}
	if c.ExportSnapshot.Valid() || (c.Operation != LifecycleCheckpointAnonymize && c.Operation != LifecycleCheckpointDelete) || c.Generation == 0 || c.ExpectedVersion == 0 || c.PrivacyEpoch == 0 || c.PolicyVersion == 0 || c.ContributorVersion == 0 {
		return invalid
	}
	if (identity.User{TenantID: c.TenantID, ID: c.SubjectID, Status: identity.StatusActive, Version: 1}).Validate(c.TenantID) != nil {
		return invalid
	}
	if _, err := identity.ParseCommandID(string(c.CommandID)); err != nil {
		return invalid
	}
	if _, err := identity.ParseCascadeID(string(c.SnapshotID)); err != nil {
		return invalid
	}
	return nil
}

// LifecycleCheckpointOutcome is this email contributor's result, not account
// closure. Only original-generation applied or proved absence completes erasure.
// Export uses applied/not-applicable for staging only, never terminal commit.
type LifecycleCheckpointOutcome string

const (
	LifecycleCheckpointApplied        LifecycleCheckpointOutcome = "applied"
	LifecycleCheckpointNotApplicable  LifecycleCheckpointOutcome = "not-applicable"
	LifecycleCheckpointPending        LifecycleCheckpointOutcome = "pending"
	LifecycleCheckpointOutcomeUnknown LifecycleCheckpointOutcome = "outcome-unknown"
)

// LifecycleCheckpointResult binds the actual non-PII retired-set digest and
// terminal outcome to its original command. Acknowledgement exists only after
// known commit of the same transaction's retirement, removal and checkpoint.
// Pending/unknown results contain no usable completion or content digest.
// Export instead returns its exact staged Fragment and matching ContentDigest,
// with no retirement count, hold or acknowledgement; owning Work still commits.
type LifecycleCheckpointResult struct {
	Command         LifecycleCheckpointCommand
	Outcome         LifecycleCheckpointOutcome
	ContentDigest   [32]byte
	RetiredCount    uint32
	Held            bool
	Acknowledgement identity.LifecycleAcknowledgementV1
	// Fragment is populated only after staging through original live export
	// Work. It grants no commit, worker publication or erasure acknowledgement.
	Fragment identity.PrivacyExportFragmentV1 `json:",omitzero"`
}

// LifecycleCheckpointContributor is the injected storage-neutral email owner
// port. Implementations authenticate exact original tenant/subject, snapshot,
// command, policy and contributor version inside the owning transaction. The
// actual bounded set, original retirement authority and durable checkpoint
// must commit together. Unknown commits require original-command reconciliation;
// no caller callback, identifier string or missing read can prove completion.
// Export binds the original sealed snapshot and stages through live original
// Work, retaining its sole fragment, cut and commit authority without a journal.
type LifecycleCheckpointContributor interface {
	ContributeLifecycle(context.Context, LifecycleCheckpointCommand) (LifecycleCheckpointResult, error)
}

func (LifecycleCheckpointCommand) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("email.LifecycleCheckpointCommand(redacted)"))
}
func (LifecycleCheckpointResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("email.LifecycleCheckpointResult(redacted)"))
}

package apikey

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
)

// DeletionKeyCommand selects one bounded native USER-key checkpoint under an
// already committed deletion confirmation. These identifiers are correlation,
// never a deletion grant. Retain the exact batch command after an uncertain
// outcome; a retry cannot select a new command, generation or checkpoint.
type DeletionKeyCommand struct {
	CommandID                                   identity.CommandID
	OriginalCommandID                           identity.CommandID
	TenantID                                    identity.TenantID
	UserID                                      identity.UserID
	CascadeID                                   identity.CascadeID
	Generation                                  uint64
	UserVersion, AuthorityVersion, PrivacyEpoch uint64
	ExpectedCheckpointVersion                   uint64
}

func (r DeletionKeyCommand) Validate() error {
	_, commandErr := identity.ParseCommandID(string(r.CommandID))
	_, originalErr := identity.ParseCommandID(string(r.OriginalCommandID))
	_, cascadeErr := identity.ParseCascadeID(string(r.CascadeID))
	user := identity.User{TenantID: r.TenantID, ID: r.UserID, Status: identity.StatusActive, Version: 1}
	if commandErr != nil || originalErr != nil || r.CommandID == r.OriginalCommandID || cascadeErr != nil || user.Validate(r.TenantID) != nil || r.Generation != 1 || r.UserVersion == 0 || r.AuthorityVersion == 0 || r.PrivacyEpoch == 0 || r.ExpectedCheckpointVersion == ^uint64(0) {
		return ErrInvalid
	}
	return nil
}

type DeletionKeyState string

const (
	DeletionKeysPending        DeletionKeyState = "pending"
	DeletionKeysApplied        DeletionKeyState = "applied"
	DeletionKeysOutcomeUnknown DeletionKeyState = "outcome-unknown"
)

// DeletionKeyResult describes this consumer only. Acknowledgement is present
// only after the final exact owned key set and checkpoint are proven committed.
// Pending and unknown results never acknowledge cleanup or account completion.
// Revoked is this original batch's count, not a fresh grant or current status.
//
// A held result with State Applied reports only a committed completion that
// the hold cannot hide: it carries the original Acknowledgement and no
// Receipt, CheckpointVersion or Revoked, and it answers the same for any
// batch CommandID of the scope.
type DeletionKeyResult struct {
	State             DeletionKeyState
	Held              bool
	CheckpointVersion uint64
	Revoked           uint32
	Receipt           identity.CommandResult
	Acknowledgement   identity.LifecycleAcknowledgementV1
}

type DeletionKeyContributor interface {
	ContributeDeletionKeys(context.Context, DeletionKeyCommand) (DeletionKeyResult, error)
}

func (DeletionKeyCommand) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey.DeletionKeyCommand(redacted)")
}
func (DeletionKeyCommand) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (DeletionKeyResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey.DeletionKeyResult(redacted)")
}
func (DeletionKeyResult) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }

package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// OneTapSignupPreparationRefusalContributor belongs only to the exact native
// One Tap owner. Restore authenticates a closed encrypted refusal of explicit
// signup policy against original command and generation. Cleanup borrows the
// existing fenced Work to erase original grant custody; it cannot create an
// identity, consume browser state, issue a session or close Work.
type OneTapSignupPreparationRefusalContributor interface {
	FeatureAdmissionPreparationContributor
	RestoreOneTapSignupPreparationRefusal(context.Context, identity.Command, uint64, []byte) (bool, error)
	CleanupOneTapSignupPreparationRefusal(context.Context, Work) error
}

func oneTapSignupCallbackClaim(q claimRequest) bool {
	return q.feature != nil && *q.feature == OneTapCallbackOperation()
}

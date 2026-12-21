package postgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
)

var errEmailResetPreparationRecipientInactive = errors.New("email reset preparation recipient is inactive")

// Only the registered email reset owner knows how to seal a neutral reply
// while keeping the original risk and CAPTCHA evidence. Never ask it to
// restart generation or reselect a recipient after the root fence rejects it.
type emailResetPreparationSuppression interface {
	GenerateSuppressedResetRequest(context.Context, uint64) ([]byte, error)
}

// SuppressResetRequestPreparation clears the admitted email reset recipient
// after the native Password owner suppresses delivery. It is valid only inside
// the same preparation admission, never during Apply or under a different owner.
func (w Work) SuppressResetRequestPreparation(ctx context.Context, owner FeatureExecutionContributor) error {
	if w.state == nil {
		return invalidWork()
	}
	if ctx == nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	b, feature, life, err := w.FeatureScope(owner)
	if err != nil || w.state.featurePreparationCommand == nil || !resetRecipientIssuanceRequestOperation(feature.Operation) ||
		b.UserID != "" || b.AnonymousFlowID == "" ||
		feature.Contributor != (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) ||
		w.state.resetRecipient == nil || !sameParticipant(owner, w.state.resetRecipient.owner) {
		return w.fail(ctx, invalidWork())
	}
	if feature.Operation == identity.OTPPasswordResetRequestOperation() && !otpResetRequestScope(b, &feature, w.state.subjectType, &life) {
		return w.fail(ctx, invalidWork())
	}
	w.state.resetRecipient = nil
	return nil
}

func (c *Coordinator) retainGeneratedFeaturePreparation(ctx context.Context, q claimRequest, r preparationReservation, owner [16]byte, wire []byte) ([]byte, error) {
	err := c.retainSubjectFeaturePreparation(ctx, q, r.journal, owner, wire, preparationRetentionSubjects{
		emailReset: r.emailResetUser, mfaOTPLogin: r.mfaOTPLoginUser,
		mfaActiveTOTP: r.mfaActiveTOTPUser,
	})
	if err == nil {
		return wire, nil
	}
	if !errors.Is(err, errEmailResetPreparationRecipientInactive) {
		return nil, err
	}
	clear(wire)
	neutral, ok := r.admission.(emailResetPreparationSuppression)
	if !ok {
		return nil, err
	}
	// The failed retention transaction has released its locks. Seal outside
	// SQL, then let the same claim and journal owner admit only these bytes.
	wire, err = neutral.GenerateSuppressedResetRequest(ctx, r.journal.generation)
	if err != nil || ctx.Err() != nil || len(wire) == 0 || len(wire) > maximumPreparationCiphertext {
		clear(wire)
		return nil, invalidPreparation()
	}
	if err := c.retainFeaturePreparation(ctx, q, r.journal, owner, wire); err != nil {
		clear(wire)
		return nil, err
	}
	return wire, nil
}

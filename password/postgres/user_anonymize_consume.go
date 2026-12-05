package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// ConsumeUserAnonymizePassword rechecks retained original cookie, synchronizer,
// password and authority custody, then consumes the exact committed signed
// record only in its owning native Work. It does not activate anonymization or
// renew the original proof age. Every error must abort that same transaction;
// the Work owns its deadline and holds all owner locks through commit.
func (a UserAnonymizePrimaryAdmission) ConsumeUserAnonymizePassword(ctx context.Context, w kernel.UserAnonymizePasswordWork) error {
	expected, ok := a.original.UserAnonymize()
	if ctx == nil || !ok || a.primary.custody == nil || expected.Binding.UserID == identity.UserID(expected.Binding.ActorID) {
		return identity.ForbiddenError{}
	}
	intent, digest, err := w.Intent()
	if err != nil {
		return err
	}
	if intent != expected {
		return identity.ForbiddenError{}
	}
	wantedDigest, err := a.CustodyDigest()
	if err != nil {
		return err
	}
	if digest != wantedDigest {
		return identity.ForbiddenError{}
	}

	state := a.primary.custody()
	if state.source == nil || state.source.source == nil {
		return identity.ForbiddenError{}
	}
	source := state.source.source
	// The typed intent keeps the administrative target. Only authentication
	// lookup and the password-owned record belong to its distinct actor.
	actorBinding := expected.Binding
	actorBinding.UserID = identity.UserID(actorBinding.ActorID)
	actor, err := originalUserAnonymizeActor(source.c.Profile, state.original, actorBinding)
	if err != nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireOriginal(ctx, actor.directory, actor.credential, actor.policy); err != nil {
		return err
	}
	if actor.factor.FactorID != "" {
		if err := mfapg.RequireUserAnonymizeConsumptionActorTOTP(ctx, w, actor.factor.FactorID, actor.factorState()); err != nil {
			return err
		}
	}
	// RequireCSRF also locks and rechecks the exact stored session and family.
	if err := sessionpg.RequireCSRF(ctx, w, source.c.Session, state.original, state.request.CSRFToken, state.csrfKey); err != nil {
		return err
	}
	if err := requireUnlinkPasswordMaterial(ctx, w, actor.credential.Credential, source.repository.limits); err != nil {
		return err
	}
	if err := unlinkPrimaryTime(ctx, w, state); err != nil {
		return err
	}
	if err := consumeBoundReauthenticationRecord(ctx, w, actorBinding, state.record, func(ctx context.Context) error {
		return unlinkPrimaryTime(ctx, w, state)
	}); err != nil {
		return err
	}
	// If the marker write waited behind another primary lock, an expired proof
	// must still abort the provisional mark instead of reaching admission.
	return unlinkPrimaryTime(ctx, w, state)
}

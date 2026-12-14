package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// OAuthFirstPasswordRegistration selects the initial-password owner for the
// separate original OAuth proof profile. The declaration does not authenticate
// that proof or grant authority to consume it.
func OAuthFirstPasswordRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: FirstPasswordRegistration().Contributor,
		Operation:   identity.OAuthFirstPasswordOperation(),
	}
}

// OAuthFirstPasswordContributor owns the proof-backed initial write. The
// coordinator invokes consumption in the same Work before allowing a password
// reference or verifier to be created. The contributor retains responsibility
// for current source authority, signed provenance and the final expiry fence.
type OAuthFirstPasswordContributor interface {
	FirstPasswordContributor
	ConsumeOAuthFirstPasswordProof(context.Context, Work, identity.Command) error
}

// RequireOAuthFirstPasswordProofApply permits only the active OAuth-specific
// proof-consumption step for the original command. It grants no proof verdict.
func (w Work) RequireOAuthFirstPasswordProofApply(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	progress := w.state.firstPassword
	if progress == nil || !progress.oauth || progress.proofConsumed || progress.command != command || !sameParticipant(progress.owner, owner) {
		return w.fail(ctx, invalidFirstPassword())
	}
	return nil
}

// RequireOAuthFirstPasswordProofCommit guards only the original command's
// final current-authority read. Consumption and native creation must already
// be provisional in the same Work. It cannot consume, renew or commit proof.
func (w Work) RequireOAuthFirstPasswordProofCommit(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	progress := w.state.firstPassword
	if !w.state.featureCommitting || progress == nil || !progress.oauth || !progress.proofConsumed || !progress.created || progress.command != command || !sameParticipant(progress.owner, owner) {
		return w.fail(ctx, invalidFirstPassword())
	}
	return nil
}

func initialPasswordOperation(op identity.FeatureOperation) bool {
	return op == FirstPasswordRegistration().Operation || op == identity.OAuthFirstPasswordOperation()
}

func validOAuthFirstPasswordPlan(plan CommandPlan) bool {
	if plan.Feature == nil || *plan.Feature != OAuthFirstPasswordRegistration() || plan.SubjectType != "credential" || plan.CommandCounters == nil {
		return false
	}
	if plan.OTP != nil || plan.Capability != nil || plan.CapabilityIssuance != nil || plan.Delivery != nil || plan.RiskEvidence != nil || plan.CaptchaEvidence != nil {
		return false
	}
	if plan.Lifecycle == nil || *plan.Lifecycle != (LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}) || len(plan.Audits) != 1 {
		return false
	}
	audit := plan.Audits[0]
	return audit.EventType == "identity.password.set" && audit.Required && audit.RequiredRecordCount == 1 && audit.RetentionClass == "protected"
}

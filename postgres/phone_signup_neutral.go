package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const phoneSignupRequestAcceptanceProfile = "identity-phone-signup-request-acceptance-v1"

// Reuse the existing acceptance envelope so both results remain part of the
// original command declaration; unrelated profiles keep their exact base bytes.
func encodePhoneSignupRequestAcceptancePlan(b identity.CommandBinding, fp [32]byte, p CommandPlan) ([]byte, error) {
	if !validPhoneSignupRequestAcceptancePlan(b, p) {
		return nil, invalidPlan()
	}
	p.PhoneSignupRequestAcceptance = false
	return encodeAcceptanceBase(b, fp, p, phoneSignupRequestAcceptanceProfile)
}

func validPhoneSignupRequestAcceptancePlan(b identity.CommandBinding, p CommandPlan) bool {
	registration := PhoneSignupSendRegistration()
	if !p.PhoneSignupRequestAcceptance || p.Feature == nil || *p.Feature != registration ||
		b.ValidateFor(registration.Operation) != nil || b.ActorKind != authorization.SubjectServiceAccount ||
		b.UserID != "" || b.AnonymousFlowID == "" || b.RecordID != string(b.CommandID) ||
		p.SubjectType != "authentication_attempt" || p.Lifecycle == nil ||
		*p.Lifecycle != (LifecyclePlan{EventType: "otp.sent.v1", AfterVersion: 1}) || len(p.Audits) != 1 ||
		p.Audits[0].EventType != "identity.identifier.request_verification" ||
		!p.Audits[0].Required || p.Audits[0].RetentionClass != "standard" {
		return false
	}
	// Like ordinary native Send, initiation's risk/attempt/CAPTCHA admission is
	// owned by its feature preparation, not a consuming RiskEvidence or OTP
	// participant. This profile must not introduce or suppress those participants.
	if p.SignupAcceptance || p.SignupCaptchaRequired || p.MagicLinkRequestAcceptance ||
		p.Capability != nil || p.CapabilityIssuance != nil || p.AccountLinkState != nil || p.OTP != nil ||
		p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation ||
		p.IdentifierAdmission != nil || p.MagicLinkRegistration != nil || p.PasskeyRegistration != nil ||
		p.MFACompletion != nil || p.MFAContinuation != nil || p.OrganizationInvitationOrigin != nil ||
		p.PrivacyExportDownloadGeneration != 0 || p.PrivacyExportCancellationVersion != 0 ||
		p.SSOBreakGlassPolicyVersion != 0 || p.SSOBreakGlassConsumption != nil ||
		p.SCIMUserUpdate != nil || p.SCIMBulkDenial != 0 || p.APIKeyVerification != nil {
		return false
	}
	return p.Delivery == nil || validDeliveryPlan(p.Delivery) && len(p.Delivery.Intents) == 1 &&
		p.Delivery.Intents[0].SubjectID == b.AnonymousFlowID
}

// Only the primary number classifier may select the declared alternate branch.
// A final availability change must fail the whole transaction: dropping staged
// envelopes cannot roll back a challenge already written by the native owner.
func (w Work) recordPhoneSignupNumberSelection(ctx context.Context, plan *admittedKernelPlan, available bool) error {
	if !plan.phoneSignupRequestAcceptance {
		return nil
	}
	if w.state.featureCommitting {
		if !w.state.phoneSignupNumberChecked || w.state.phoneSignupRequestAccepted == available {
			return w.fail(ctx, identity.ConflictError{})
		}
		return nil
	}
	if !w.state.featureApplying || w.state.phoneSignupNumberChecked ||
		!available && w.state.delivery != nil && (len(w.state.delivery.envelopes) != 0 || w.state.delivery.bytes != 0) {
		return w.fail(ctx, invalidWork())
	}
	w.state.phoneSignupNumberChecked = true
	w.state.phoneSignupRequestAccepted = !available
	return nil
}

func phoneSignupNeutralEffectsDeclared(w Work) bool {
	if w.state == nil || w.state.execution == nil || w.state.execution.reservation == nil || w.state.execution.reservation.plan == nil {
		return false
	}
	s, p := w.state, w.state.execution.reservation.plan
	return s.phoneSignupNumberChecked && s.phoneSignupRequestAccepted && p.phoneSignupRequestAcceptance &&
		!s.registrationAccepted && !s.magicLinkRequestAccepted && !p.signupAcceptance && !p.magicLinkRequestAcceptance &&
		p.feature != nil && *p.feature == PhoneSignupSendRegistration()
}

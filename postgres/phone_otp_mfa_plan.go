package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

func phoneOTPMFAOperation(p CommandPlan) bool {
	return p.Feature != nil && p.Feature.Operation == phoneOTPMFAOperationDescriptor() && p.Feature.Contributor == otpDescriptor()
}

func phoneOTPMFAOperationDescriptor() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.signin", SchemaID: "identity.phone.signin.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// The separate envelope retains the original consuming submission and child.
// An ordinary phone signin remains its existing flat OTP plan; neither an
// operation name nor a subject declaration enables continuation issuance.
func validPhoneOTPMFAPlanMode(b identity.CommandBinding, p CommandPlan, allowUngenerated bool) bool {
	m, i := p.MFAContinuation, p.CapabilityIssuance
	if !phoneOTPMFAOperation(p) || b.ValidateFor(phoneOTPMFAOperationDescriptor()) != nil || b.UserID != "" || b.AnonymousFlowID == "" {
		return false
	}
	if m == nil || p.OTP == nil || p.OTP.Mode != OTPConsume || validateOTPPlan(p) != nil || p.SubjectType != "authentication_attempt" {
		return false
	}
	if p.Capability != nil || p.MFACompletion != nil || p.MagicLinkRegistration != nil || p.MagicLinkRequestAcceptance || p.SignupAcceptance || p.Delivery != nil || p.RiskEvidence != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation || p.IdentifierAdmission != nil || p.CommandCounters != nil {
		return false
	}
	if p.Lifecycle == nil || *p.Lifecycle != (LifecyclePlan{EventType: "mfa.challenge.created.v1"}) || len(p.Contributors) == 0 || m.PolicyVersion == 0 || m.FactorVersion == 0 {
		return false
	}
	if (identity.User{ID: m.UserID, TenantID: b.TenantID, Status: identity.StatusActive, Version: 1}).Validate(b.TenantID) != nil {
		return false
	}
	// This initial profile prepares the complete server-owned OTP attempt before
	// admission. It does not expose a second output-generation preparation path.
	if allowUngenerated && ungeneratedMFAContinuation(m) {
		return false
	}
	if _, err := identity.ParseCommandID(string(m.ID)); err != nil {
		return false
	}
	if m.ScopeDigest == ([32]byte{}) || !postgresExactTime(m.IssuedAt) || !postgresExactTime(m.ExpiresAt) || m.IssuedAt.Nanosecond() != 0 || m.ExpiresAt.Nanosecond() != 0 || m.IssuedAt.Unix() <= 0 || !m.ExpiresAt.After(m.IssuedAt) || m.ExpiresAt.Sub(m.IssuedAt) > 5*time.Minute {
		return false
	}
	if i == nil {
		return false
	}
	return validCapabilityIssuancePlan(i) && len(i.Grants) == 1 && i.RegistrationUserID == "" && i.ResetRecipientUserID == "" && i.MagicLinkRecipientUserID == "" && i.RequiredPasswordChangeUserID == "" && i.MFAContinuationUserID == m.UserID && i.Grants[0].Purpose == "identity.mfa.complete" && i.Grants[0].CapabilityID == string(m.ID) && i.Grants[0].MaxUses == 1 && i.Grants[0].ExpiresAt.Equal(m.ExpiresAt) && p.Contributors[len(p.Contributors)-1] == i.Contributor
}

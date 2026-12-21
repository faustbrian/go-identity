package postgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const currentAddressChangeRequestSchema = "identity.email.change-request.current-address-v1"

// CurrentAddressChangeRequestOperation selects old-address challenge issuance,
// not the existing new-address attachment or confirmation. Its positive record
// version must remain unchanged. The declaration carries no proof, permission,
// current-address possession or authority to attach a candidate or issue a session.
func CurrentAddressChangeRequestOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.change-request", SchemaID: currentAddressChangeRequestSchema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
}

func currentAddressChangeRequestClaimed(b identity.CommandBinding, p CommandPlan) bool {
	return b.SchemaID == currentAddressChangeRequestSchema || p.Feature != nil && p.Feature.Operation.SchemaID == currentAddressChangeRequestSchema
}

// Wrapped issuance and delivery codecs visit their effect-free base as well.
// Registry admission separately requires either the complete preparation or
// the complete final declaration; these structural checks grant no execution.
func validCurrentAddressChangeRequestDeclaration(b identity.CommandBinding, p CommandPlan) bool {
	if p.Feature == nil || p.Feature.Operation != CurrentAddressChangeRequestOperation() || b.ValidateFor(p.Feature.Operation) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) || b.UserID == "" ||
		p.Feature.Contributor != (ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}) || p.SubjectType != "identifier" ||
		p.Lifecycle == nil || p.Lifecycle.EventType != "email.change-requested.v1" || p.Lifecycle.BeforeVersion == 0 || p.Lifecycle.BeforeVersion == ^uint64(0) || p.Lifecycle.AfterVersion != p.Lifecycle.BeforeVersion ||
		p.CommandCounters == nil || p.CommandCounters.PolicyVersion == 0 || p.CommandCounters.Fingerprint == ([32]byte{}) || p.Capability != nil || p.OTP != nil || p.RiskEvidence != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation || p.SignupAcceptance || p.MFACompletion != nil ||
		len(p.Audits) != 1 || p.Audits[0].EventType != "identity.identifier.request_verification" || p.Audits[0].RetentionClass != "protected" {
		return false
	}
	if i := p.CapabilityIssuance; i != nil {
		if !validCapabilityIssuancePlan(i) || i.RegistrationUserID != "" || i.ResetRecipientUserID != "" || i.MagicLinkRecipientUserID != "" || i.MFAContinuationUserID != "" || i.RequiredPasswordChangeUserID != "" || len(i.Grants) != 1 || i.Grants[0].Purpose != "identity.email.change-request" {
			return false
		}
	}
	if d := p.Delivery; d != nil {
		if !validDeliveryPlan(d) || len(d.Intents) != 1 || d.Intents[0].Purpose != "identity.email.current-address-confirmation" || d.Intents[0].SubjectID != string(b.UserID) {
			return false
		}
		if p.CapabilityIssuance != nil && !d.Intents[0].ExpiresAt.Equal(p.CapabilityIssuance.Grants[0].ExpiresAt) {
			return false
		}
	}
	return true
}

func validCurrentAddressChangeRequestPlan(b identity.CommandBinding, p CommandPlan, preparation bool) bool {
	if !validCurrentAddressChangeRequestDeclaration(b, p) {
		return false
	}
	if preparation {
		return p.CapabilityIssuance == nil && p.Delivery == nil
	}
	return p.CapabilityIssuance != nil && p.Delivery != nil
}

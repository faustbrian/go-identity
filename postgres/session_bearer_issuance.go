package postgres

import (
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	sessionBearerAuthorizeID       = "identity.session.bearer-authorize"
	sessionBearerIssueID           = "identity.session.bearer-issue"
	sessionBearerAuthorizeProfile  = "identity-session-bearer-authorization-v2"
	sessionBearerIssueBaseProfile  = "identity-session-bearer-issuance-base-v2"
	sessionBearerIssueProofProfile = "identity-session-bearer-issuance-proof-v1"
	sessionBearerSourceVersionKey  = "session-bearer.source-version"
)

// SessionBearerAuthorizeRegistration selects only the native session owner of
// original bearer authorization. RecordID is the original source session, not
// the retry key or a prospective credential. Registration grants no permission
// to authorize, sign a continuation, or return a session bearer.
func SessionBearerAuthorizeRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.bearer-authorization", Version: 1},
		Operation: identity.FeatureOperation{Owner: "identity/session", OperationID: sessionBearerAuthorizeID, SchemaID: "session-bearer-authorize", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}
}

// SessionBearerIssueRegistration selects only the native owner consuming the
// dedicated bearer-issuance continuation against its original source session.
// This structural prerequisite does not verify a signed continuation, recheck
// current authority, implement bearer creation, or enable an HTTP operation.
func SessionBearerIssueRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.bearer-issuance", Version: 1},
		Operation: identity.FeatureOperation{Owner: "identity/session", OperationID: sessionBearerIssueID, SchemaID: "session-bearer-issue", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}
}

func sessionBearerRegistration(operation, schema string) FeatureRegistration {
	for _, r := range [...]FeatureRegistration{SessionBearerAuthorizeRegistration(), SessionBearerIssueRegistration()} {
		if operation == r.Operation.OperationID || schema == r.Operation.SchemaID {
			return r
		}
	}
	return FeatureRegistration{}
}

func sessionBearerSelected(f *FeatureRegistration) bool {
	if f == nil {
		return false
	}
	r := sessionBearerRegistration(f.Operation.OperationID, f.Operation.SchemaID)
	return r != (FeatureRegistration{}) && *f == r
}

func validSessionBearerBinding(b identity.CommandBinding, r FeatureRegistration) bool {
	return b.ValidateFor(r.Operation) == nil && b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(b.UserID)
}

func sessionBearerCommandMatchesSource(s identity.FeatureCommandSpec, p CommandPlan) bool {
	for _, field := range s.Fields {
		if field.Name == sessionBearerSourceVersionKey {
			return field.Value.Kind == identity.FeatureUint64 && p.SessionBearerSourceVersion != 0 && field.Value.Uint64 == p.SessionBearerSourceVersion
		}
	}
	return false
}

// API_OPERATIONS bearer-authorize/issue and SECURITY_EVENTS require these exact
// protected audits. Neither operation declares a new lifecycle consumer here.
// The signed native owner must later bind the complete source authority and
// original PostgreSQL timeline; these metadata checks cannot establish either.
func validSessionBearerShape(b identity.CommandBinding, p CommandPlan, r FeatureRegistration, action string) bool {
	if p.Feature == nil || *p.Feature != r || !validSessionBearerBinding(b, r) || p.SubjectType != "session" || p.Lifecycle != nil || p.SessionBearerSourceVersion == 0 ||
		p.CommandCounters == nil || p.CommandCounters.PolicyVersion == 0 || p.CommandCounters.Fingerprint == ([32]byte{}) ||
		len(p.Audits) != 1 || p.Audits[0].EventType != action || p.Audits[0].RetentionClass != "protected" || p.Audits[0].EventIndex != 0 {
		return false
	}
	if p.OAuthAccountAccessTokenGeneration != 0 || p.PrivacyExportDownloadGeneration != 0 || p.PrivacyExportCancellationVersion != 0 || p.SSOBreakGlassPolicyVersion != 0 ||
		p.SSOBreakGlassConsumption != nil || p.SCIMReconcileDryRunVersion != 0 || p.SCIMBulkDenial != 0 || p.SCIMUserUpdate != nil || p.APIKeyVerification != nil ||
		p.OrganizationInvitationOrigin != nil || p.MFACompletion != nil || p.MFAContinuation != nil || p.MagicLinkRegistration != nil || p.PasskeyRegistration != nil ||
		p.SignupAcceptance || p.SignupCaptchaRequired || p.MagicLinkRequestAcceptance || p.PhoneSignupRequestAcceptance || p.IdentifierAdmission != nil ||
		p.Delivery != nil || p.AccountLinkState != nil || p.OTP != nil || p.RiskEvidence != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation {
		return false
	}
	return true
}

func validSessionBearerAuthorizePlan(b identity.CommandBinding, p CommandPlan) bool {
	if !validSessionBearerShape(b, p, SessionBearerAuthorizeRegistration(), "identity.session.authorize_bearer") || p.Capability != nil {
		return false
	}
	i := p.CapabilityIssuance
	if i == nil {
		return len(p.Contributors) == 4
	}
	return len(p.Contributors) == 5 && p.Contributors[4] == i.Contributor && validCapabilityIssuancePlan(i) && len(i.Grants) == 1 &&
		i.Grants[0].Purpose == sessionBearerIssueID && i.RegistrationUserID == "" && i.ResetRecipientUserID == "" &&
		i.MagicLinkRecipientUserID == "" && i.MagicLinkRecipientClass == MagicLinkRecipientClassUnspecified && i.MFAContinuationUserID == ""
}

func validSessionBearerIssueBase(b identity.CommandBinding, p CommandPlan) bool {
	return validSessionBearerShape(b, p, SessionBearerIssueRegistration(), "identity.session.issue_bearer") &&
		p.Capability == nil && p.CapabilityIssuance == nil && len(p.Contributors) == 4
}

func validSessionBearerIssuePlan(b identity.CommandBinding, p CommandPlan) bool {
	if !validSessionBearerShape(b, p, SessionBearerIssueRegistration(), "identity.session.issue_bearer") || p.CapabilityIssuance != nil ||
		p.Capability == nil || p.Capability.Purpose != sessionBearerIssueID || validateCapabilityPlan(b, p.Capability) != nil ||
		p.Capability.ExpiresAt.Location() != time.UTC || p.Capability.ExpiresAt.Nanosecond() != 0 {
		return false
	}
	return len(p.Contributors) == 5 && p.Contributors[4] == (ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1})
}

func sessionBearerPreparationFinal(b identity.CommandBinding, original, final CommandPlan) bool {
	if !sessionBearerSelected(original.Feature) || !sessionBearerSelected(final.Feature) || *original.Feature != *final.Feature ||
		original.SessionBearerSourceVersion != final.SessionBearerSourceVersion ||
		original.CommandCounters == nil || final.CommandCounters == nil || *original.CommandCounters != *final.CommandCounters || !slices.Equal(original.Audits, final.Audits) {
		return false
	}
	if original.Feature.Operation.OperationID == sessionBearerAuthorizeID {
		return original.CapabilityIssuance == nil && validSessionBearerAuthorizePlan(b, original) &&
			validSessionBearerAuthorizePlan(b, final) && final.CapabilityIssuance != nil &&
			slices.Equal(original.Contributors, final.Contributors[:4])
	}
	return validSessionBearerIssuePlan(b, original) && validSessionBearerIssuePlan(b, final) &&
		*original.Capability == *final.Capability && slices.Equal(original.Contributors, final.Contributors)
}

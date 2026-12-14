package postgres

import (
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

const oauthRPReauthenticationStartID = "identity.oauth.reauthentication-start"

// OAuthReauthenticationCallbackPurpose identifies the one-use RP capability
// for the explicitly selected authenticated reauthentication flow. Ordinary
// signin and linking must not issue or consume this purpose.
const OAuthReauthenticationCallbackPurpose = "identity.oauth.reauthentication-callback"

// OAuthRPReauthenticationStartOperation names the distinct native original
// RP transaction whose sole callback may produce fresh reauthentication.
// The descriptor grants no session possession or callback authority.
func OAuthRPReauthenticationStartOperation() identity.FeatureOperation {
	return identity.FeatureOperation{
		Owner: "identity/oauth", OperationID: oauthRPReauthenticationStartID, SchemaID: "identity.oauth.reauthentication-start.rp-v1",
		SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired,
	}
}

// RP initiation creates only a transaction and its one original callback-state
// grant. It is distinct from callback consumption and from a signed link grant.
// This metadata selects no user, possession, allowance or execution authority;
// the exact native preparation owner must admit the original session/preauth.
func oauthRPInitiationOperation(anonymous bool) identity.FeatureOperation {
	op := identity.FeatureOperation{Owner: "identity/oauth", OperationID: "identity.account.link-start", SchemaID: "identity.account.link-start.rp-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if anonymous {
		op.OperationID, op.SchemaID, op.SubjectRequirement = "identity.oauth.signin-start", "identity.oauth.signin-start.rp-v1", identity.FeatureSubjectAnonymousFlow
	}
	return op
}

func oauthRPInitiationClaim(q claimRequest) bool {
	op, ok := oauthRPOriginalOperation(q.purpose)
	return ok && q.feature != nil && *q.feature == op
}

func oauthRPReauthenticationClaim(q claimRequest) bool {
	op := identity.OAuthReauthenticationOperation()
	return q.feature != nil && *q.feature == op && q.purpose == op.OperationID
}

func oauthRPReauthenticationStartClaim(q claimRequest) bool {
	return q.purpose == oauthRPReauthenticationStartID && q.feature != nil && *q.feature == OAuthRPReauthenticationStartOperation()
}

func oauthReauthenticationPreparationOnly(operationID string) bool {
	return operationID == oauthRPReauthenticationStartID || operationID == identity.OAuthReauthenticationOperation().OperationID
}

func oauthRPOriginalOperation(id string) (identity.FeatureOperation, bool) {
	switch id {
	case "identity.account.link-start":
		return oauthRPInitiationOperation(false), true
	case "identity.oauth.signin-start":
		return oauthRPInitiationOperation(true), true
	case oauthRPReauthenticationStartID:
		return OAuthRPReauthenticationStartOperation(), true
	default:
		return identity.FeatureOperation{}, false
	}
}

func oauthRPOriginalCallbackPurpose(id string) string {
	if id == oauthRPReauthenticationStartID {
		return OAuthReauthenticationCallbackPurpose
	}
	return "identity.oauth.callback"
}

func oauthProviderRefreshPreparationClaim(q claimRequest) bool {
	operation := identity.FeatureOperation{
		Owner: "identity/oauth", OperationID: "identity.account.refresh-token", SchemaID: "identity.account.refresh-token.pg-v1",
		SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
	}
	return q.feature != nil && *q.feature == operation && q.purpose == operation.OperationID
}

// The shared RP transaction profile fixes a ten-minute original state lifetime
// (REFERENCE_CONFIGURATION.md, struct:ref.oauth.rp_transaction). Earlier native
// deadlines may shorten it; restoration and issuance cannot renew or expand it.
const oauthRPMaximumStateLifetime = 10 * time.Minute

func oauthRPInitiationGrantSubject(b identity.CommandBinding, p CommandPlan, payload capability.Payload) (string, error) {
	enterprise := enterpriseSigninStartOperationID(b.OperationID)
	if p.CapabilityIssuance == nil || (enterprise && !validSSOEnterpriseStart(b, p)) || (!enterprise && !validOAuthRPInitiation(b, p)) {
		return "", invalidWork()
	}
	subject := string(b.UserID)
	if (enterprise && p.Feature.Operation.SubjectRequirement == identity.FeatureSubjectAnonymousFlow) || b.OperationID == "identity.oauth.signin-start" {
		// A capability subject is an opaque scope string. An anonymous flow is
		// not a local user and must never enter a UserID override or user fence.
		subject = b.AnonymousFlowID
	}
	purpose := oauthRPOriginalCallbackPurpose(b.OperationID)
	maximumLifetime := oauthRPMaximumStateLifetime
	if b.OperationID == oauthRPReauthenticationStartID && (b.CorrelationID == "" || payload.CorrelationID != b.CorrelationID) {
		return "", invalidWork()
	}
	if enterprise {
		_, selected := ssoEnterpriseStartProfile(p.Feature.Operation)
		purpose = string(selected)
		if payload.CorrelationID != b.CorrelationID {
			return "", invalidWork()
		}
		if p.Feature.Operation == SSOSAMLSigninStartOperation() {
			maximumLifetime = 5 * time.Minute
		}
	}
	meta := p.CapabilityIssuance.Grants[0]
	if payload.Subject != subject || payload.Tenant != string(b.TenantID) || payload.Resource != b.RecordID || payload.ID != meta.CapabilityID || payload.Operation != purpose || payload.Bearer || payload.MaxUses != 1 || !payload.ExpiresAt.Equal(meta.ExpiresAt) || payload.IssuedAt.Location() != time.UTC || payload.IssuedAt.Nanosecond() != 0 || payload.IssuedAt.Unix() <= 0 || !payload.NotBefore.Equal(payload.IssuedAt) || !payload.ExpiresAt.After(payload.IssuedAt) || payload.ExpiresAt.Sub(payload.IssuedAt) > maximumLifetime {
		return "", invalidWork()
	}
	return subject, nil
}

func oauthRPInitiationSelected(p CommandPlan) bool {
	if p.Feature == nil {
		return false
	}
	_, ok := oauthRPOriginalOperation(p.Feature.Operation.OperationID)
	return ok
}

func validOAuthRPInitiation(b identity.CommandBinding, p CommandPlan) bool {
	if p.Feature == nil || p.Feature.Contributor != (ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.rp-initiation", Version: 1}) || p.SubjectType != "oauth_transaction" || p.Lifecycle == nil || *p.Lifecycle != (LifecyclePlan{EventType: "oauth.rp_transaction.created.v1", AfterVersion: 1}) || p.Capability != nil || p.Delivery != nil {
		return false
	}
	op, ok := oauthRPOriginalOperation(b.OperationID)
	if !ok || p.Feature.Operation != op || b.ValidateFor(op) != nil {
		return false
	}
	if b.OperationID == oauthRPReauthenticationStartID && p.CommandCounters == nil {
		return false
	}
	if op.SubjectRequirement == identity.FeatureSubjectAnonymousFlow {
		if b.UserID != "" || b.AnonymousFlowID == "" || b.ActorKind != authorization.SubjectServiceAccount || b.ActorID == "" {
			return false
		}
	} else if b.UserID == "" || b.AnonymousFlowID != "" || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) {
		return false
	}
	if p.CapabilityIssuance == nil {
		return true
	}
	i := p.CapabilityIssuance
	return validCapabilityIssuancePlan(i) && len(i.Grants) == 1 && i.Grants[0].Purpose == capability.Purpose(oauthRPOriginalCallbackPurpose(b.OperationID)) && i.RegistrationUserID == "" && i.ResetRecipientUserID == "" && i.MagicLinkRecipientUserID == "" && i.MFAContinuationUserID == ""
}

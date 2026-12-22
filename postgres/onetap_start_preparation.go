package postgres

import (
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

const (
	oneTapStartPurpose    = "identity.oauth.onetap-start"
	oneTapCallbackPurpose = "identity.oauth.onetap-callback"
	// The link grant has its own purpose, so a sign-in grant can never be
	// consumed as a link or the reverse.
	oneTapLinkCallbackPurpose = "identity.oauth.onetap-link-callback"
)

// oneTapStartGrantPurpose is the one callback grant purpose a start issues.
func oneTapStartGrantPurpose(op identity.FeatureOperation) string {
	if op == OneTapLinkStartOperation() {
		return oneTapLinkCallbackPurpose
	}
	return oneTapCallbackPurpose
}

// OneTapStartOperation selects only the prepared native One Tap start. It
// grants no browser, credential, callback or final-session authority.
func OneTapStartOperation() identity.FeatureOperation {
	return identity.FeatureOperation{
		Owner: "identity/oauth/onetap", OperationID: oneTapStartPurpose,
		SchemaID: "oauth-onetap-start-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow,
	}
}

// OneTapCallbackOperation selects consumption of the original native One Tap
// flow in the native callback. It grants no browser, proof or session authority.
func OneTapCallbackOperation() identity.FeatureOperation {
	return identity.FeatureOperation{
		Owner: "identity/oauth/onetap", OperationID: oneTapCallbackPurpose,
		SchemaID: "oauth-onetap-callback-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow,
	}
}

func validOneTapCallbackBinding(b identity.CommandBinding) bool {
	return b.ActorKind == authorization.SubjectServiceAccount && b.RecordID == b.AnonymousFlowID && b.ValidateFor(OneTapCallbackOperation()) == nil
}

func oneTapCallbackDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.onetap-completion", Version: 1}
}

func oneTapStartClaim(q claimRequest) bool {
	return q.feature != nil && q.purpose == oneTapStartPurpose && oneTapStartOperation(*q.feature)
}

func oneTapCallbackClaim(q claimRequest) bool {
	return q.feature != nil && q.purpose == oneTapCallbackPurpose && oneTapCallbackOperation(*q.feature)
}

func oneTapStartSelected(p CommandPlan) bool {
	return p.Feature != nil && p.Feature.Operation.OperationID == oneTapStartPurpose
}

func oneTapStartDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.onetap-initiation", Version: 1}
}

func validOneTapStartBinding(b identity.CommandBinding) bool {
	return b.ActorKind == authorization.SubjectServiceAccount && b.RecordID == b.AnonymousFlowID && b.ValidateFor(OneTapStartOperation()) == nil
}

// validOneTapAnyStartBinding admits the anonymous start or the signed-in link
// start, each only under its own exact schema.
func validOneTapAnyStartBinding(b identity.CommandBinding) bool {
	if b.SchemaID == OneTapLinkStartOperation().SchemaID {
		return validOneTapLinkStartBinding(b)
	}
	return validOneTapStartBinding(b)
}

func validOneTapStartPlan(b identity.CommandBinding, p CommandPlan) bool {
	lifecycle := LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}
	if p.Feature == nil || !oneTapStartOperation(p.Feature.Operation) || b.SchemaID != p.Feature.Operation.SchemaID || !validOneTapAnyStartBinding(b) || p.Feature.Contributor != oneTapStartDescriptor() ||
		p.SubjectType != "preauth_transaction" || p.Lifecycle == nil || *p.Lifecycle != lifecycle || p.Capability != nil || p.Delivery != nil || p.CommandCounters != nil {
		return false
	}
	i := p.CapabilityIssuance
	return i == nil || validCapabilityIssuancePlan(i) && len(i.Grants) == 1 && string(i.Grants[0].Purpose) == oneTapStartGrantPurpose(p.Feature.Operation) &&
		i.RegistrationUserID == "" && i.ResetRecipientUserID == "" && i.MagicLinkRecipientUserID == "" && i.MFAContinuationUserID == ""
}

func oneTapStartGrantSubject(b identity.CommandBinding, p CommandPlan, payload capability.Payload) (string, error) {
	if !validOneTapStartPlan(b, p) || p.CapabilityIssuance == nil {
		return "", invalidWork()
	}
	meta := p.CapabilityIssuance.Grants[0]
	// A capability subject is an opaque scope: the anonymous flow, or the
	// signed-in user who started the link flow. The flow is always the resource.
	subject := b.AnonymousFlowID
	if p.Feature.Operation == OneTapLinkStartOperation() {
		subject = string(b.UserID)
	}
	if payload.Subject != subject || payload.Resource != b.RecordID || payload.Tenant != string(b.TenantID) ||
		payload.CorrelationID != b.CorrelationID || payload.ID != meta.CapabilityID || string(payload.Operation) != oneTapStartGrantPurpose(p.Feature.Operation) ||
		payload.Bearer || payload.MaxUses != 1 || !payload.ExpiresAt.Equal(meta.ExpiresAt) {
		return "", invalidWork()
	}
	// Match the original five-minute One Tap callback pre-auth profile; the
	// native owner separately fences its exact provider, origin and deadline.
	issued := payload.IssuedAt
	if issued.Location() != time.UTC || issued.Unix() <= 0 || issued.Nanosecond() != 0 || !payload.NotBefore.Equal(issued) || !payload.ExpiresAt.After(issued) || payload.ExpiresAt.Sub(issued) > 5*time.Minute {
		return "", invalidWork()
	}
	return subject, nil
}

package postgres

import (
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	ssoBreakGlassConsumeAudit      = "identity.sso.use_break_glass"
	ssoBreakGlassConsumeCapability = "sso.break-glass.consume.capability"
	ssoBreakGlassConsumeIssue      = "sso.break-glass.consume.issue-command"
	ssoBreakGlassConsumePolicy     = "sso.break-glass.consume.policy-version"
	ssoBreakGlassConsumePreAuth    = "sso.break-glass.consume.preauth"
	ssoBreakGlassConsumeSession    = "sso.break-glass.consume.session"
)

// SSOBreakGlassConsumeOperation names the restricted recovery transaction. Its
// subject is the named recipient, not the acting service or an authenticated
// principal. A successful receipt leaves the organization policy unchanged.
// The operation shape alone does not enable registration or execution.
func SSOBreakGlassConsumeOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: ssoBreakGlassConsumeID, SchemaID: ssoBreakGlassConsumeID + ".native-v1",
		SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
}

// SSOBreakGlassConsumeDescriptor identifies the exact native recovery
// transaction independently of the privileged issuing operation.
func SSOBreakGlassConsumeDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.break-glass-consumption", Version: 1}
}

// SSOBreakGlassConsumeIntent binds the original grant, scoped browser flow
// and newly prepared private recovery session. The unchanged enforcement
// revision is independent of the command's service authorization revision.
// IDs never authenticate possession. Proof, browser cookie and session token
// remain in their respective native owners, not in the retained command.
type SSOBreakGlassConsumeIntent struct {
	PolicyVersion     uint64
	IssuanceCommandID identity.CommandID
	PreAuthID         identity.PreAuthTransactionID
	CapabilityID      string
	SessionID         identity.CommandID
}

// SSOBreakGlassConsumeFields encodes one exact native recovery intent. It does
// not authorize use, reserve the capability or issue a recovery session.
func SSOBreakGlassConsumeFields(intent SSOBreakGlassConsumeIntent) ([]identity.FeatureField, error) {
	if intent.PolicyVersion == 0 || intent.PolicyVersion == ^uint64(0) {
		return nil, invalidPlan()
	}
	if _, err := identity.ParseCommandID(string(intent.IssuanceCommandID)); err != nil {
		return nil, invalidPlan()
	}
	if _, err := identity.ParsePreAuthTransactionID(string(intent.PreAuthID)); err != nil {
		return nil, invalidPlan()
	}
	if _, err := identity.ParseSubjectID(intent.CapabilityID); err != nil {
		return nil, invalidPlan()
	}
	if _, err := identity.ParseCommandID(string(intent.SessionID)); err != nil {
		return nil, invalidPlan()
	}
	ids := [...]string{string(intent.IssuanceCommandID), string(intent.PreAuthID), intent.CapabilityID, string(intent.SessionID)}
	for i, id := range ids {
		if slices.Contains(ids[:i], id) {
			return nil, invalidPlan()
		}
	}
	return []identity.FeatureField{
		{Name: ssoBreakGlassConsumeCapability, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: intent.CapabilityID}},
		{Name: ssoBreakGlassConsumeIssue, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(intent.IssuanceCommandID)}},
		{Name: ssoBreakGlassConsumePolicy, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: intent.PolicyVersion}},
		{Name: ssoBreakGlassConsumePreAuth, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(intent.PreAuthID)}},
		{Name: ssoBreakGlassConsumeSession, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(intent.SessionID)}},
	}, nil
}

func validSSOBreakGlassConsumeBinding(b identity.CommandBinding) bool {
	if b.ValidateFor(SSOBreakGlassConsumeOperation()) != nil || b.ActorKind != authorization.SubjectServiceAccount ||
		string(b.ActorID) == string(b.UserID) || b.CorrelationID != string(b.CommandID) {
		return false
	}
	for _, value := range []string{b.RecordID, string(b.UserID)} {
		for _, ch := range []byte(value) {
			if ch < '!' || ch > '~' {
				return false
			}
		}
	}
	return true
}

func decodeSSOBreakGlassConsume(command identity.Command) (SSOBreakGlassConsumeIntent, bool) {
	f, ok := command.Feature()
	_, token := command.SessionToken()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if !ok || f.Operation != SSOBreakGlassConsumeOperation() || !validSSOBreakGlassConsumeBinding(f.Binding) ||
		len(f.Fields) != 5 || token || cookie || code || recovery {
		return SSOBreakGlassConsumeIntent{}, false
	}
	var intent SSOBreakGlassConsumeIntent
	for _, field := range f.Fields {
		switch field.Name {
		case ssoBreakGlassConsumeCapability:
			intent.CapabilityID = field.Value.Text
		case ssoBreakGlassConsumeIssue:
			intent.IssuanceCommandID = identity.CommandID(field.Value.Text)
		case ssoBreakGlassConsumePolicy:
			intent.PolicyVersion = field.Value.Uint64
		case ssoBreakGlassConsumePreAuth:
			intent.PreAuthID = identity.PreAuthTransactionID(field.Value.Text)
		case ssoBreakGlassConsumeSession:
			intent.SessionID = identity.CommandID(field.Value.Text)
		}
	}
	exact, err := SSOBreakGlassConsumeFields(intent)
	if err != nil || !slices.EqualFunc(f.Fields, exact, equalSAMLIDPLogoutField) || !distinctSSOBreakGlassConsumeCommand(f.Binding, intent) {
		return SSOBreakGlassConsumeIntent{}, false
	}
	return intent, true
}

func distinctSSOBreakGlassConsumeCommand(b identity.CommandBinding, intent SSOBreakGlassConsumeIntent) bool {
	return b.CommandID != intent.IssuanceCommandID && b.CommandID != intent.SessionID &&
		string(b.CommandID) != string(intent.PreAuthID) && string(b.CommandID) != intent.CapabilityID
}

func validSSOBreakGlassConsumeIntent(b identity.CommandBinding, intent SSOBreakGlassConsumeIntent) bool {
	_, err := SSOBreakGlassConsumeFields(intent)
	return err == nil && distinctSSOBreakGlassConsumeCommand(b, intent)
}

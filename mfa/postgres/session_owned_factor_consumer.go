package mfapostgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// A privacy mutation neither issues authentication nor changes the session.
// Its original owner freezes the source session and privacy scope in intent,
// fences password/directory/user policy, then requires this exact current factor
// and cookie CSRF before its original same-Work preference write and lifecycle.
func lastLoginPreferenceFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "session.last-login-method-preference", Version: 1}) {
		return false
	}
	var kind session.LastLoginMethodPreferenceKind
	switch f.Operation.OperationID {
	case "identity.session.last-method-durable-opt-in":
		kind = session.LastLoginMethodOptIn
	case "identity.session.last-method-durable-clear":
		kind = session.LastLoginMethodClear
	case "identity.session.last-method-durable-withdraw":
		kind = session.LastLoginMethodWithdraw
	default:
		return false
	}
	operation, _ := kind.Operation()
	if f.Operation != operation || b.ValidateFor(operation) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) {
		return false
	}
	return life == (kernel.LifecyclePlan{EventType: operation.OperationID + ".v1"})
}

// sessionOwnedFactorConsumer admits the session-owned consumers a
// password/MFA session reaches with any factor: its own last-login
// preference, organization selection, OAuth logout start and OIDC end-session.
// Their predicates bind only the operation, record and lifecycle, never the
// factor kind; MFA management actions stay refused.
func sessionOwnedFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	return lastLoginPreferenceFactorConsumer(b, f, life) || organizationSelectionFactorConsumer(b, f, life) || oauthLogoutStartFactorConsumer(b, f, life) ||
		oidcEndSessionFactorConsumer(b, f, life)
}

// organizationSelectionFactorConsumer admits only the organization
// membership owner's self-session active-organization selection: the session
// user acts for itself on its own session record, advancing that record by one
// version. The session owner binds RecordID to the selected session itself.
func organizationSelectionFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	operation := identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.active-set", SchemaID: "organization-active-selection", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}) || f.Operation != operation || b.ValidateFor(operation) != nil {
		return false
	}
	if b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) || b.RecordID == "" || life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) {
		return false
	}
	return life == (kernel.LifecyclePlan{EventType: "session.organization_changed.v1", BeforeVersion: life.BeforeVersion, AfterVersion: life.BeforeVersion + 1})
}

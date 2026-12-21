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
func nativeTOTPPreferenceFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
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

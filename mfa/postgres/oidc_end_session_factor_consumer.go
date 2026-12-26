package mfapostgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// oidcEndSessionFactorConsumer admits the native OIDC RP-initiated end-session
// revoking a password/MFA session: the exact operation and oauth-server owner,
// the user's own session as record, and its single revoked event. The TOTP,
// OTP and security-key session fences admit it so the recorded factor guards
// the logout.
func oidcEndSessionFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	op := identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.end-session", SchemaID: "identity.oauth-server.end-session.native-rp-logout-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	owner := kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}
	return f.Operation == op && f.Contributor == owner && b.ValidateFor(op) == nil && b.RecordID != "" &&
		b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(b.UserID) &&
		life.EventType == "session.revoked.v1" && life.EventIndex == 0 && life.BeforeVersion != 0 && life.BeforeVersion != ^uint64(0) && life.AfterVersion == life.BeforeVersion+1
}

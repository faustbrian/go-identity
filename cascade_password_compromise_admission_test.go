package identity_test

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func passwordCompromiseCascadeResult(t *testing.T) identity.CommandResult {
	t.Helper()
	r := featureResult()
	op := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.mark-compromised", SchemaID: "identity.password.mark-compromised.admin-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired}
	r.Binding.OperationID, r.Binding.SchemaID, r.Binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	r.Binding.RecordID = "AAAAAAAAAAAAAAAAAAAABA"
	r.Binding.ActorID = "incident-operator"
	r.Binding.ActorKind = authorization.SubjectServiceAccount
	r.Feature = &identity.FeatureReceipt{Operation: op, BeforeVersion: 3, AfterVersion: 4}
	id, err := identity.ParseCascadeID("AAAAAAAAAAAAAAAAAAAABQ")
	if err != nil {
		t.Fatal(err)
	}
	r.Cascade = &identity.LifecycleCascadeAdmission{CascadeID: id, Generation: 1, Kind: identity.PasswordCompromiseCascade, TenantID: r.Binding.TenantID, UserID: r.Binding.UserID, AuthorityVersion: 6, ManifestVersion: "identity-lifecycle-consumers-v1", Status: identity.RevocationPending}
	// Keep the expected v1 manifest independent of the function under test.
	for _, owner := range []string{"identity/session", "identity/session/valkey", "identity/password", "capability/postgres", "identity/mfa", "identity/oauth", "oauth-server", "identity/delivery", "audit"} {
		r.Cascade.Owners = append(r.Cascade.Owners, identity.RevocationOwnerReceipt{Owner: owner, Status: identity.RevocationPending})
	}
	return r
}

// A committed password compromise carries exactly its pending cascade, with
// the v1 manifest; an invented, missing or reshaped admission is refused.
func TestPasswordCompromiseCascadeAdmitsOnlyExactPendingCascade(t *testing.T) {
	r := passwordCompromiseCascadeResult(t)
	if err := r.Validate(); err != nil {
		t.Fatal("exact password compromise admission denied", err)
	}
	human := passwordCompromiseCascadeResult(t)
	human.Binding.ActorKind = authorization.SubjectUser
	if err := human.Validate(); err != nil {
		t.Fatal("a human operator's compromise was denied", err)
	}
	for name, mutate := range map[string]func(*identity.CommandResult){
		"absent cascade":       func(r *identity.CommandResult) { r.Cascade = nil },
		"identifier invented":  func(r *identity.CommandResult) { r.Cascade.IdentifierID = "AAAAAAAAAAAAAAAAAAAABg" },
		"foreign tenant":       func(r *identity.CommandResult) { r.Cascade.TenantID = "other-tenant" },
		"foreign user":         func(r *identity.CommandResult) { r.Cascade.UserID = "AAAAAAAAAAAAAAAAAAAABw" },
		"wrong kind":           func(r *identity.CommandResult) { r.Cascade.Kind = identity.FactorResetCascade },
		"wrong generation":     func(r *identity.CommandResult) { r.Cascade.Generation++ },
		"missing cascade id":   func(r *identity.CommandResult) { r.Cascade.CascadeID = "" },
		"wrong manifest":       func(r *identity.CommandResult) { r.Cascade.ManifestVersion = "future-manifest" },
		"completed cleanup":    func(r *identity.CommandResult) { r.Cascade.Status = identity.RevocationCompleted },
		"unknown limitation":   func(r *identity.CommandResult) { r.Cascade.ExternalLimitations = []identity.PolicyReason{"unproved"} },
		"unadvanced authority": func(r *identity.CommandResult) { r.Cascade.AuthorityVersion = 1 },
		"missing consumer":     func(r *identity.CommandResult) { r.Cascade.Owners = r.Cascade.Owners[1:] },
		"reordered consumer": func(r *identity.CommandResult) {
			r.Cascade.Owners[0], r.Cascade.Owners[1] = r.Cascade.Owners[1], r.Cascade.Owners[0]
		},
		"applied consumer":  func(r *identity.CommandResult) { r.Cascade.Owners[2].Status = identity.RevocationCompleted },
		"api key actor":     func(r *identity.CommandResult) { r.Binding.ActorKind = authorization.SubjectAPIKey },
		"uncommitted owner": func(r *identity.CommandResult) { r.Outcome = identity.CommitOutcomeNotCommitted },
	} {
		t.Run(name, func(t *testing.T) {
			r := passwordCompromiseCascadeResult(t)
			mutate(&r)
			if r.Validate() == nil {
				t.Fatal("invented password compromise admission accepted")
			}
		})
	}
}

package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// The breach refusal is journaled only by the coordinator, only for the
// password-creating signup and reset completions, and replays as its typed
// finite failure.
func TestGenerationRefusalAllowlistIsClosed(t *testing.T) {
	signup := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.signup", SchemaID: "password-signup", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	username := identity.FeatureOperation{Owner: "identity/username", OperationID: "identity.username.signup", SchemaID: "username-signup", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted}
	allowed := []identity.FeatureOperation{signup, username, credentialResetOperation(), phonePasswordResetOperation(), identity.OTPPasswordResetOperation()}
	for _, op := range allowed {
		if !generationRefusalAllowed(op, FeatureFailurePasswordBreached) || !featureFailureCodeAllowed(op, FeatureFailurePasswordBreached) {
			t.Fatal("an allowlisted password operation cannot journal a breach", op.OperationID, op.SchemaID)
		}
		for _, other := range []FeatureFailureCode{FeatureFailureConflict, FeatureFailurePreparationDenied, FeatureFailureOTPSendLimited} {
			if generationRefusalAllowed(op, other) {
				t.Fatal("a generation refusal admitted another code", op.OperationID, other)
			}
		}
	}
	changed := signup
	changed.SchemaVersion = 2
	for _, op := range []identity.FeatureOperation{changed, identity.OTPPasswordResetRequestOperation(), organizationDeletionOperation(), adminUserDeleteOperation(), {Owner: "identity/password", OperationID: "identity.password.change", SchemaID: "password-change", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}} {
		if generationRefusalAllowed(op, FeatureFailurePasswordBreached) || featureFailureCodeAllowed(op, FeatureFailurePasswordBreached) {
			t.Fatal("an operation outside the allowlist may journal a breach", op.OperationID, op.SchemaID)
		}
	}
	if !generationRefusalCode(FeatureFailurePasswordBreached) || generationRefusalCode(FeatureFailurePreparationDenied) || !FeatureFailurePasswordBreached.valid() {
		t.Fatal("the breach code is not exactly the generation refusal code")
	}
	var typed TypedFeatureFailureError
	if err := featureFailureError(FeatureFailurePasswordBreached); !errors.As(err, &typed) || typed.Code != FeatureFailurePasswordBreached {
		t.Fatal("a journaled breach does not replay as its typed failure", err)
	}
}

// A breach terminal is a denied NotCommitted result of its own allowlisted
// operation; any other class, outcome or operation is refused.
func TestGenerationRefusalResultShape(t *testing.T) {
	op := credentialResetOperation()
	q := claimRequest{feature: &op}
	b := identity.CommandBinding{ActorKind: authorization.SubjectServiceAccount}
	result := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeNotCommitted, Feature: &identity.FeatureReceipt{Operation: op}}
	if !validFeatureFailureResult(q, result, FeatureFailurePasswordBreached, "denied") {
		t.Fatal("a denied breach terminal was refused")
	}
	if validFeatureFailureResult(q, result, FeatureFailurePasswordBreached, "conflict") {
		t.Fatal("a breach journaled under another class was accepted")
	}
	committed := result
	committed.Outcome = identity.CommitOutcomeCommitted
	if validFeatureFailureResult(q, committed, FeatureFailurePasswordBreached, "denied") {
		t.Fatal("a committed breach terminal was accepted")
	}
	other := identity.OTPPasswordResetRequestOperation()
	if validFeatureFailureResult(claimRequest{feature: &other}, identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeNotCommitted, Feature: &identity.FeatureReceipt{Operation: other}}, FeatureFailurePasswordBreached, "denied") {
		t.Fatal("a breach terminal of an unlisted operation was accepted")
	}
}

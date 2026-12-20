package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestSelectedOAuthReauthenticationRetainsOriginalActorAndTarget(t *testing.T) {
	op := identity.OAuthAccountSelectionContinuationOperation()
	current := codecBinding()
	current.OperationID, current.SchemaID, current.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	current.ActorKind, current.ActorID = authorization.SubjectUser, "original-actor"
	current.RecordID = "original-grant"
	current.CorrelationID = string(current.CommandID)
	previous := current
	previous.CommandID = "AgICAgICAgICAgICAgICAg"
	previous.CorrelationID = string(previous.CommandID)
	if !oauthContinuationHandoffScope(current, previous) {
		t.Fatal("exact original A/B selected continuation cannot hand off terminal age expiry")
	}
	feature := &FeatureRegistration{Contributor: (&oauthHandoffProbe{}).Descriptor(), Operation: op}
	class, _, _, safe := abortFeatureClassification(OAuthReauthenticationRequiredError{}, feature)
	var reauthenticate OAuthReauthenticationRequiredError
	if class != "reauthentication-required" || !errors.As(safe, &reauthenticate) {
		t.Fatal("selected age expiry lost existing durable reauthentication classification")
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.ActorID = "foreign-actor" },
		func(b *identity.CommandBinding) { b.UserID = "foreign-target" },
		func(b *identity.CommandBinding) { b.TenantID = "foreign" },
		func(b *identity.CommandBinding) { b.RecordID = "foreign-grant" },
		func(b *identity.CommandBinding) { b.PolicyVersion++ },
		func(b *identity.CommandBinding) { b.SchemaID = oauthContinuationOperation().SchemaID },
	} {
		changed := previous
		mutate(&changed)
		if oauthContinuationHandoffScope(current, changed) {
			t.Fatal("selected handoff widened retained A/B or original scope")
		}
	}
	ordinary := oauthContinuationOperation()
	current.SchemaID, previous.SchemaID = ordinary.SchemaID, ordinary.SchemaID
	if oauthContinuationHandoffScope(current, previous) {
		t.Fatal("ordinary same-human schema acquired cross-account handoff")
	}
}

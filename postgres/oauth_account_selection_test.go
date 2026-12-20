package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestOAuthAccountSelectionSourceScopePreservesOriginalActorAndSelectedSubject(t *testing.T) {
	original, _ := identity.NewCommandID()
	selection, _ := identity.NewCommandID()
	continuation, _ := identity.NewCommandID()
	registration := SessionAccountSetSelectRegistration()
	source := identity.CommandBinding{CommandID: selection, TenantID: "tenant", UserID: "selected-b", ActorID: "original-a", ActorKind: authorization.SubjectUser,
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: registration.Operation.SchemaVersion,
		PolicyID: "selection-policy", PolicyVersion: 9, RecordID: "original-container-01", CorrelationID: string(selection)}
	scope := OAuthAccountSelectionScope{OriginalCommandID: original, Source: source, BeforeVersion: 2, AfterVersion: 3, RequestFingerprint: [32]byte{1}}
	binding := identity.CommandBinding{CommandID: continuation, TenantID: "tenant", UserID: "selected-b", ActorID: "original-a", ActorKind: authorization.SubjectUser,
		OperationID: "identity.oauth-server.continue", SchemaID: "identity.oauth-server.continue.account-selection-v1", SchemaVersion: 1,
		PolicyID: "oauth-policy", PolicyVersion: 9, RecordID: string(original), CorrelationID: string(continuation)}
	if !oauthAccountSelectionScopeMatches(binding, scope) {
		t.Fatal("original actor and actual selected subject were not admitted structurally")
	}
	ordinary := binding
	ordinary.SchemaID = oauthContinuationOperation().SchemaID
	if oauthAccountSelectionScopeMatches(ordinary, scope) {
		t.Fatal("ordinary same-human continuation accepted cross-account selection")
	}
	for _, change := range []func(*OAuthAccountSelectionScope){
		func(s *OAuthAccountSelectionScope) { s.OriginalCommandID = selection },
		func(s *OAuthAccountSelectionScope) { s.Source.TenantID = "foreign" },
		func(s *OAuthAccountSelectionScope) { s.Source.ActorID = "selected-b" },
		func(s *OAuthAccountSelectionScope) { s.Source.UserID = "foreign" },
		func(s *OAuthAccountSelectionScope) { s.BeforeVersion = 0 },
		func(s *OAuthAccountSelectionScope) { s.AfterVersion = s.BeforeVersion },
		func(s *OAuthAccountSelectionScope) { s.RequestFingerprint = [32]byte{} },
	} {
		invalid := scope
		change(&invalid)
		if oauthAccountSelectionScopeMatches(binding, invalid) {
			t.Fatal("foreign or unbound selection source matched the original OAuth scope")
		}
	}
}

func TestOAuthAccountSelectionConsentDoesNotRelaxOrdinarySchema(t *testing.T) {
	_, command, plan, ordinaryOwner, _ := oauthConsentPlanFixture(t)
	spec, _ := command.Feature()
	binding := spec.Binding
	binding.ActorID = "original-a"
	binding.UserID = "selected-b"
	if validOAuthConsentProfile(binding, plan) {
		t.Fatal("ordinary consent schema accepted a different actor and selected subject")
	}
	selected := identity.OAuthAccountSelectionContinuationOperation()
	original, _ := identity.NewCommandID()
	binding.SchemaID, binding.RecordID = selected.SchemaID, string(original)
	copyFeature := *plan.Feature
	copyFeature.Operation = selected
	plan.Feature = &copyFeature
	if !validOAuthConsentProfile(binding, plan) {
		t.Fatal("separate selected schema was not admitted structurally")
	}
	if validOAuthAccountSelectionOwner(binding, ordinaryOwner) {
		t.Fatal("ordinary consent owner supplied no exact committed-selection scope")
	}
}

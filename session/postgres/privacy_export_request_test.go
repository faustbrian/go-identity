package postgres

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

const privacyExportTestCommandID identity.CommandID = "AQEBAQEBAQEBAQEBAQEBAQ"

func privacyExportRequestIntentFixture(t *testing.T) (*PrivacyExportRequestPreparer, PrivacyExportIntakeRequest, session.Session) {
	t.Helper()
	record, _, profile := privacySessionFixture(t)
	spec, _ := record.Bindings()
	spec.TenantID, spec.UserID = "AgICAgICAgICAgICAgICAg", "AwMDAwMDAwMDAwMDAwMDAw"
	spec.Authentication.Proof.Tenant, spec.Authentication.Proof.Subject = string(spec.TenantID), string(spec.UserID)
	directory, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: spec.TenantID}, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := (authoritypg.AuthorityScope{TenantID: authorization.TenantID(spec.TenantID), PolicyNamespace: profile.PolicyNamespace, SubjectID: authorization.SubjectID(spec.UserID)}).Key()
	if err != nil {
		t.Fatal(err)
	}
	vector, _ := spec.Authority.Bindings()
	vector.Global.ScopeKey, vector.Tenant.ScopeKey, vector.User.ScopeKey = directory.Global, directory.Tenant, directory.User
	vector.Identifier.ScopeKey, vector.Credential.ScopeKey = directory.Identifier, directory.Credential
	vector.SessionFamily.ScopeKey, vector.Session.ScopeKey, vector.Authorization.ScopeKey = keys.Family, keys.Session, policy
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	record, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("synthetic-privacy-request-key"))
	if err != nil {
		t.Fatal(err)
	}
	config := PrivacyExportRequestPreparerConfig{PolicyID: "privacy-policy", PolicyVersion: 9, MaximumBytes: 1 << 20, ArtifactTTL: time.Hour}
	config.Source.Profile = IdentifierAdmissionConfig(profile)
	for _, owner := range identity.PrivacyExportContributorsV1() {
		config.Projections = append(config.Projections, identity.PrivacyExportProjectionSpecV1{ContributorID: owner, ProjectionID: identity.PrivacyExportStagedSubjectV1})
	}
	return &PrivacyExportRequestPreparer{config: config}, PrivacyExportIntakeRequest{Key: key, Scope: "subject", ArtifactFormat: "identity-portable-json-v1"}, record
}

func TestPrivacyExportRequestIntentDerivesOwnerAndCurrentVersions(t *testing.T) {
	owner, req, record := privacyExportRequestIntentFixture(t)
	current := kernel.PrivacyExportRequestState{IdentityVersion: 4, AuthorityVersion: 5, PrivacyEpoch: 6}
	intent, scope, err := owner.intent(req, privacyExportTestCommandID, record, current)
	spec, _ := record.Bindings()
	if err != nil || intent.Binding.CommandID != privacyExportTestCommandID || intent.Binding.CorrelationID != string(privacyExportTestCommandID) ||
		intent.Binding.TenantID != spec.TenantID || intent.Binding.UserID != spec.UserID || intent.Binding.ActorID != identity.ActorID(spec.UserID) ||
		intent.SessionID != spec.SessionID || intent.SessionVersion != spec.Version || intent.ExpectedIdentityVersion != 4 || intent.ExpectedAuthorityVersion != 5 || intent.ExpectedPrivacyEpoch != 6 ||
		scope.Request.Action != "identity.privacy-export.request" || string(scope.Request.Resource.ID) != string(spec.UserID) || scope.PolicyRevision != 9 || intent.Proof.Payload().ID != "" {
		t.Fatal("server did not preserve original owner, versions or key", err)
	}
	if _, err := identity.PrivacyExportIntentDigest(intent); err != nil {
		t.Fatal("native request is not exact root intent", err)
	}
	intent.Projections[0].ProjectionID = identity.PrivacyExportSubjectJournalV1
	if owner.config.Projections[0].ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		t.Fatal("returned intent mutated trusted profile")
	}
	for _, bad := range []PrivacyExportIntakeRequest{{Key: req.Key, Scope: "other", ArtifactFormat: req.ArtifactFormat}, {Key: req.Key, Scope: req.Scope, ArtifactFormat: "csv"}} {
		if _, _, err := owner.intent(bad, privacyExportTestCommandID, record, current); err == nil {
			t.Fatal("unsupported scope, format or missing original key admitted")
		}
	}
	current.AuthorityVersion++
	if _, _, err := owner.intent(req, privacyExportTestCommandID, record, current); err == nil {
		t.Fatal("stale session authority renewed from current primary")
	}
}

func TestPrivacyExportPreparedRequestIsOpaqueAndNotUnsignedAdmission(t *testing.T) {
	var zero PrivacyExportPreparedRequest
	if _, err := zero.IntentForReauthentication(); err == nil {
		t.Fatal("zero preparation supplied reauthentication intent")
	}
	owner, req, record := privacyExportRequestIntentFixture(t)
	intent, scope, err := owner.intent(req, privacyExportTestCommandID, record, kernel.PrivacyExportRequestState{IdentityVersion: 4, AuthorityVersion: 5, PrivacyEpoch: 6})
	if err != nil {
		t.Fatal(err)
	}
	prepared := PrivacyExportPreparedRequest{owner: owner, intent: intent, caller: scope}
	copy, err := prepared.IntentForReauthentication()
	if err != nil {
		t.Fatal(err)
	}
	copy.Projections[0].ProjectionID = identity.PrivacyExportSubjectJournalV1
	again, _ := prepared.IntentForReauthentication()
	if again.Projections[0].ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		t.Fatal("preparation intent could be rewritten")
	}
	if _, err := json.Marshal(prepared); err == nil || fmt.Sprintf("%#v", prepared) != "postgres.PrivacyExportPreparedRequest(redacted)" {
		t.Fatal("prepared session intent leaked")
	}
	if _, err := owner.Prepare(t.Context(), req); err == nil {
		t.Fatal("metadata-only preparer authenticated a session")
	}
}

package apikeyhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// Transport-only port. Genuine current administrator/target authority and
// original atomic terminal state are exercised by the native PostgreSQL test.
type administrativeRevocationWireOwner struct {
	request     apikey.AdministrativeRevocation
	calls       int
	wrongTarget bool
}

func (o *administrativeRevocationWireOwner) RevokeForUser(_ context.Context, r apikey.AdministrativeRevocation) (identity.CommandResult, error) {
	o.request, o.calls = r, o.calls+1
	id, _ := identity.NewCommandID()
	op := identity.FeatureOperation{Owner: "identity/apikey", OperationID: "identity.apikey.delete", SchemaID: "apikey-delete-administrator-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	target := r.UserID
	if o.wrongTarget {
		target = "other-user"
	}
	binding := identity.CommandBinding{CommandID: id, TenantID: r.Authentication.TenantID, UserID: target, ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: string(r.KeyID), SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 1, CorrelationID: string(id)}
	return identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "wire-fixture-audit", Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: r.ExpectedVersion, AfterVersion: r.ExpectedVersion + 1}}, nil
}

func TestAdministrativeRevocationWireKeepsActualActorAndExactTarget(t *testing.T) {
	f := newFixture(t)
	owner := &administrativeRevocationWireOwner{}
	feature, err := NewAdministrativeRevocationFeature(AdministrativeRevocationFeatureConfig{Config: f.config.Config, Revoker: owner})
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	request := f.request("delete", `{"userID":"target-user","keyID":"key-a","expectedVersion":3}`)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request)
	var result commandResponse
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || w.Code != 200 || !result.Committed || result.Secret != "" || result.Key != nil || result.Recovery == nil || result.Recovery.UserID != "target-user" || result.Recovery.ActorID != "user-a" {
		t.Fatal("administrator result replaced target/actor or disclosed credential", w.Code)
	}
	if owner.request.Authentication.Bearer.Token() != f.token || owner.request.UserID != "target-user" || owner.request.KeyID != "key-a" || owner.request.ExpectedVersion != 3 || owner.request.Network != "198.51.100.1" {
		t.Fatal("administrator wire lost original native input")
	}
	for _, body := range []string{`{"keyID":"key-a","expectedVersion":3}`, `{"userID":"target-user","keyID":"key-a","expectedVersion":3,"organizationID":"org-a"}`, `{"userID":"target-user","keyID":"key-a","expectedVersion":3,"actorID":"invented"}`} {
		bad := httptest.NewRecorder()
		h.ServeHTTP(bad, f.request("delete", body))
		if bad.Code != 400 || owner.calls != 1 {
			t.Fatal("ambiguous administrator intent reached native owner", bad.Code)
		}
	}
	owner.wrongTarget = true
	bad := httptest.NewRecorder()
	h.ServeHTTP(bad, f.request("delete", `{"userID":"target-user","keyID":"key-a","expectedVersion":3}`))
	if bad.Code != http.StatusServiceUnavailable {
		t.Fatal("wrong native target escaped administrator receipt projection", bad.Code)
	}
}

package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestAPIKeyDeletionAdmissionCannotBorrowZeroWork(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var w Work
	if _, err := w.RequireAPIKeyDeletionAdmission(ctx, nil, APIKeyDeletionAdmission{}); err == nil {
		t.Fatal("zero Work exposed native deletion admission")
	}
}

func TestAPIKeyDeletionAdmissionRequiresExactClosedSourceScope(t *testing.T) {
	x := APIKeyDeletionAdmission{Scope: DeletionCascadeScope{TenantID: "tenant", UserID: "subject", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}, Selection: DeletionConsumerSelection{ID: "identity/apikey", Contract: StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1}, OriginalCommandID: "AgICAgICAgICAgICAgICAg", UserVersion: 3, AuthorityVersion: 4, PrivacyEpoch: 2, ActorID: "key-deletion-worker"}
	op := APIKeyDeletionRevokeOperation()
	b := identity.CommandBinding{TenantID: "tenant", UserID: "subject", ActorID: x.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, RecordID: "subject", SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: string(x.OriginalCommandID)}
	f := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/apikey/postgres", ContractID: "identity.apikey.deletion", Version: 1}, Operation: op}
	l := LifecyclePlan{EventType: "api_key.user_deletion_revoked.v1", AfterVersion: 1}
	if !validAPIKeyDeletionAdmissionBinding(b, f, l, x) {
		t.Fatal("exact deletion Work scope rejected")
	}
	for _, change := range []func(*APIKeyDeletionAdmission){func(x *APIKeyDeletionAdmission) { x.Scope.TenantID = "other" }, func(x *APIKeyDeletionAdmission) { x.Scope.UserID = "other" }, func(x *APIKeyDeletionAdmission) { x.Scope.Generation = 2 }, func(x *APIKeyDeletionAdmission) { x.ActorID = "other" }, func(x *APIKeyDeletionAdmission) { x.OriginalCommandID = "" }, func(x *APIKeyDeletionAdmission) { x.Selection.ID = "identity/email" }, func(x *APIKeyDeletionAdmission) { x.UserVersion = 0 }, func(x *APIKeyDeletionAdmission) { x.PrivacyEpoch = 0 }} {
		bad := x
		change(&bad)
		if validAPIKeyDeletionAdmissionBinding(b, f, l, bad) {
			t.Fatal("mismatched deletion source admitted")
		}
	}
	foreignOriginal := x
	foreignOriginal.OriginalCommandID = "AwMDAwMDAwMDAwMDAwMDAw"
	if validAPIKeyDeletionAdmissionBinding(b, f, l, foreignOriginal) {
		t.Fatal("Feature binding did not retain the original confirmation")
	}
	b.ActorKind = authorization.SubjectUser
	if validAPIKeyDeletionAdmissionBinding(b, f, l, x) {
		t.Fatal("human revoke substituted for original deletion worker")
	}
}

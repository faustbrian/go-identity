package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestBearerAuthorizeNativeReceiptPreservesSourceVersion(t *testing.T) {
	op := kernel.SessionBearerAuthorizeRegistration().Operation
	binding := revokeBinding()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	binding.RecordID = "original-password-browser-session"
	result := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "protected-authorization-audit",
		Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 7, AfterVersion: 7}}
	if err := result.Validate(); err != nil {
		t.Fatal("authorization of a continuation must retain the unchanged source session version without inventing a session mutation", err)
	}
}

package session_test

import (
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func ExampleNewCanonicalRevokeFamilyCommand() {
	op := session.CanonicalRevokeFamilyOperation()
	binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AgICAgICAgICAgICAgICAg", UserID: "AwMDAwMDAwMDAwMDAwMDAw", ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: "BAQEBAQEBAQEBAQEBAQEBA", PolicyID: "family-revoke", PolicyVersion: 9, CorrelationID: "BQUFBQUFBQUFBQUFBQUFBQ"}
	command, err := session.NewCanonicalRevokeFamilyCommand(binding, 7, "BgYGBgYGBgYGBgYGBgYGBg")
	if err != nil {
		panic(err)
	}
	intent, selected := command.CanonicalRevokeFamily()
	fmt.Println(intent.Binding.SchemaID, intent.ExpectedVersion, selected)
	// Output: session-family-revoke-canonical 7 true
}

package passwordpostgres

import (
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// This exercises pure command scope over signed-original fixture custody. It
// does not claim live session, fresh-proof consumption or PostgreSQL admission.
func currentAddressPrimaryFixture(t *testing.T, op identity.FeatureOperation) (EmailPrimaryAdmission, identity.CommandBinding) {
	t.Helper()
	owner, request, fields, binding := phonePrimaryFixture(t, "identity.email.change-request")
	owner.primary.action = false
	var sessionFields []identity.FeatureField
	for i, f := range fields {
		if strings.HasPrefix(f.Name, "source-session.") {
			sessionFields = append(sessionFields, f)
		}
		fields[i].Name = strings.Replace(f.Name, "password.action-primary.", "email.primary.", 1)
	}
	original, err := sessionpg.OriginalSessionFromFields(binding.TenantID, binding.UserID, sessionFields)
	if err != nil {
		t.Fatal(err)
	}
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	primary := EmailPrimaryRequest{TenantID: request.TenantID, CommandID: request.CommandID, AddressID: identity.IdentifierID(binding.RecordID), Session: request.Session, Proof: request.Proof, Caller: request.Caller}
	state := emailPrimaryCustody{source: owner.primary, request: primary, original: original, fields: fields}
	return EmailPrimaryAdmission{custody: func() emailPrimaryCustody { return state }}, binding
}

func TestCurrentAddressPrimaryCannotBorrowOtherProofOwners(t *testing.T) {
	for _, op := range []identity.FeatureOperation{kernel.CurrentAddressChangeRequestOperation(), kernel.CurrentAddressChangeConfirmationOperation()} {
		for _, change := range []func(*EmailPrimarySource){
			func(s *EmailPrimarySource) { s.action = true },
			func(s *EmailPrimarySource) { s.factor = &mfapg.EmailChangeFactorSource{} },
			func(s *EmailPrimarySource) { s.config.Action = "identity.email.verification-send" },
		} {
			admission, binding := currentAddressPrimaryFixture(t, op)
			state := admission.custody()
			source := *state.source
			change(&source)
			state.source = &source
			admission = EmailPrimaryAdmission{custody: func() emailPrimaryCustody { return state }}
			if _, err := admission.Command(binding, nil); err == nil {
				t.Fatal("another proof owner borrowed closed current-address schema")
			}
		}
	}
}

func TestCurrentAddressPrimaryPreservesOriginalCommandSessionAndRecord(t *testing.T) {
	for _, op := range []identity.FeatureOperation{kernel.CurrentAddressChangeRequestOperation(), kernel.CurrentAddressChangeConfirmationOperation()} {
		admission, binding := currentAddressPrimaryFixture(t, op)
		command, err := admission.Command(binding, nil)
		if err != nil {
			t.Fatal("original email action proof cannot construct its selected command", err)
		}
		spec, ok := command.Feature()
		token, has := command.SessionToken()
		if !ok || !has || spec.Binding != binding || spec.Operation != op || token.Token() != admission.custody().request.Session.Token() {
			t.Fatal("selected scope substituted original command, record or session")
		}
		for _, mutate := range []func(*identity.CommandBinding){
			func(b *identity.CommandBinding) { b.RecordID = "other-email" },
			func(b *identity.CommandBinding) { b.ActorID = "other-user" },
			func(b *identity.CommandBinding) { b.TenantID = "other-tenant" },
			func(b *identity.CommandBinding) { b.UserID = "other-user" },
			func(b *identity.CommandBinding) { b.SchemaVersion++ },
			func(b *identity.CommandBinding) { b.OperationID = "identity.email.verification-send" },
		} {
			changed := binding
			mutate(&changed)
			if _, err := admission.Command(changed, nil); err == nil {
				t.Fatal("changed scope borrowed original action proof")
			}
		}
	}
}

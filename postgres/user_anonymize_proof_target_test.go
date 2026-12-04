package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func anonymizationProofIntent() identity.UserAnonymizeCommandSpec {
	return identity.UserAnonymizeCommandSpec{
		Binding: identity.CommandBinding{
			CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "test-tenant", UserID: "target-user",
			ActorID: "test-admin", ActorKind: authorization.SubjectUser, OperationID: identity.UserAnonymizeOperation,
			SchemaID: identity.UserAnonymizeSchema, SchemaVersion: 1, PolicyID: "privacy-policy", PolicyVersion: 3,
			CorrelationID: "test-request",
		},
		ExpectedUserVersion: 3, ExpectedAuthorityVersion: 5, ExpectedPrivacyEpoch: 7,
		ExpectedLegalHoldVersion: 9, RetentionPolicyVersion: 11,
		Reason: "retention-expired", ConsumerManifestSHA256: [32]byte{1},
	}
}

func TestUserAnonymizeProofDigestBindsExactIntent(t *testing.T) {
	spec := anonymizationProofIntent()
	bind := func(spec identity.UserAnonymizeCommandSpec) [32]byte {
		t.Helper()
		command, err := identity.NewUserAnonymizeCommand(spec)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := UserAnonymizeProofDigest(command)
		if err != nil || digest == ([32]byte{}) {
			t.Fatal("valid typed intent has no proof binding", err)
		}
		return digest
	}
	baseline := bind(spec)
	if baseline != bind(spec) {
		t.Fatal("identical command resumed with different binding")
	}
	for _, edit := range []func(*identity.UserAnonymizeCommandSpec){
		func(s *identity.UserAnonymizeCommandSpec) { s.Binding.TenantID = "other-tenant" },
		func(s *identity.UserAnonymizeCommandSpec) { s.Binding.ActorID = "other-admin" },
		func(s *identity.UserAnonymizeCommandSpec) { s.Binding.UserID = "other-target" },
		func(s *identity.UserAnonymizeCommandSpec) { s.Binding.CommandID = "AgICAgICAgICAgICAgICAg" },
		func(s *identity.UserAnonymizeCommandSpec) { s.Binding.PolicyVersion++ },
		func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedUserVersion++ },
		func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedAuthorityVersion++ },
		func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedPrivacyEpoch++ },
		func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedLegalHoldVersion++ },
		func(s *identity.UserAnonymizeCommandSpec) { s.RetentionPolicyVersion++ },
		func(s *identity.UserAnonymizeCommandSpec) { s.Reason = "other-reason" },
		func(s *identity.UserAnonymizeCommandSpec) { s.ConsumerManifestSHA256[0]++ },
	} {
		other := spec
		edit(&other)
		if bind(other) == baseline {
			t.Fatal("changed native intent retained the original proof binding")
		}
	}
	if _, err := UserAnonymizeProofDigest(identity.Command{}); err == nil {
		t.Fatal("zero command became a typed proof binding")
	}
	spec.Binding.ActorID = identity.ActorID(spec.Binding.UserID)
	self, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UserAnonymizeProofDigest(self); err == nil {
		t.Fatal("the distinct-administrator proof profile accepted a self target")
	}
}

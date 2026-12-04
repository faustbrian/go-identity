package identity_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func userAnonymizeSpec() identity.UserAnonymizeCommandSpec {
	return identity.UserAnonymizeCommandSpec{
		Binding: identity.CommandBinding{
			CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "customer-a",
			ActorID: "privacy-admin", ActorKind: authorization.SubjectUser, OperationID: identity.UserAnonymizeOperation,
			SchemaID: identity.UserAnonymizeSchema, SchemaVersion: 1, PolicyID: "privacy", PolicyVersion: 3,
			CorrelationID: "privacy-case",
		},
		ExpectedUserVersion: 11, ExpectedAuthorityVersion: 5, ExpectedPrivacyEpoch: 2,
		ExpectedLegalHoldVersion: 7, RetentionPolicyVersion: 13,
		Reason: "retention-expired", ConsumerManifestSHA256: [32]byte{1},
	}
}

func TestUserAnonymizeCommandRetainsExactOriginalIntent(t *testing.T) {
	spec := userAnonymizeSpec()
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := command.UserAnonymize()
	if !ok || got != spec {
		t.Fatal("anonymization command did not retain the original tenant, target, actor and expected versions")
	}
	got.ExpectedPrivacyEpoch++
	if current, ok := command.UserAnonymize(); !ok || current != spec {
		t.Fatal("command changed when mutating its readback")
	}
	for _, candidate := range []struct {
		name string
		edit func(*identity.UserAnonymizeCommandSpec)
	}{
		{"wrong operation", func(s *identity.UserAnonymizeCommandSpec) { s.Binding.OperationID = "identity.user.suspend" }},
		{"nonhuman actor", func(s *identity.UserAnonymizeCommandSpec) { s.Binding.ActorKind = authorization.SubjectAPIKey }},
		{"missing target", func(s *identity.UserAnonymizeCommandSpec) { s.Binding.UserID = "" }},
		{"alternate target", func(s *identity.UserAnonymizeCommandSpec) { s.Binding.RecordID = "other" }},
		{"authority overflow", func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedAuthorityVersion = ^uint64(0) }},
		{"missing privacy fence", func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedPrivacyEpoch = 0 }},
		{"missing hold fence", func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedLegalHoldVersion = 0 }},
		{"missing retention policy", func(s *identity.UserAnonymizeCommandSpec) { s.RetentionPolicyVersion = 0 }},
		{"missing manifest", func(s *identity.UserAnonymizeCommandSpec) { s.ConsumerManifestSHA256 = [32]byte{} }},
		{"noncode reason", func(s *identity.UserAnonymizeCommandSpec) { s.Reason = "private case details" }},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			bad := spec
			candidate.edit(&bad)
			if result, err := identity.NewUserAnonymizeCommand(bad); err == nil {
				t.Error("invalid input became a trusted command")
			} else if _, ok := result.UserAnonymize(); ok {
				t.Error("rejected input retained usable command data")
			}
		})
	}
}

func TestUserAnonymizeCannotBeRegisteredAsAnotherOwnersFeature(t *testing.T) {
	operation := identity.FeatureOperation{
		Owner: "identity/session", OperationID: identity.UserAnonymizeOperation,
		SchemaID: identity.UserAnonymizeSchema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
	}
	if err := operation.Validate(); err == nil {
		t.Fatal("anonymization operation could be registered as another owner's feature")
	}
	if _, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: userAnonymizeSpec().Binding, Operation: operation}); err == nil {
		t.Fatal("the general feature constructor accepted a competing anonymization command")
	}
}

func TestUserAnonymizeReceiptNeverClaimsCleanup(t *testing.T) {
	s := userAnonymizeSpec()
	pending := identity.UserAnonymizeReceipt{
		PreviousUserVersion: 11, UserVersion: 12, PreviousAuthorityVersion: 5, AuthorityVersion: 6,
		PreviousPrivacyEpoch: 2, PrivacyEpoch: 3, LegalHold: true, LegalHoldVersion: 7,
		RetentionPolicyVersion: 13, ConsumerManifestSHA256: s.ConsumerManifestSHA256,
		CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1, Status: identity.RevocationPending,
		ManifestVersion: "identity-lifecycle-consumers-v1",
	}
	committed := identity.CommandResult{Binding: s.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "privacy-audit", UserAnonymize: &pending}
	if err := committed.Validate(); err != nil {
		t.Fatal("committed admission with an active hold should remain pending", err)
	}
	for _, edit := range []func(*identity.UserAnonymizeReceipt){
		func(p *identity.UserAnonymizeReceipt) { p.Status = identity.RevocationCompleted },
		func(p *identity.UserAnonymizeReceipt) { p.Generation++ },
		func(p *identity.UserAnonymizeReceipt) { p.PrivacyEpoch++ },
		func(p *identity.UserAnonymizeReceipt) { p.AuthorityVersion-- },
		func(p *identity.UserAnonymizeReceipt) { p.LegalHoldVersion = 0 },
		func(p *identity.UserAnonymizeReceipt) { p.ConsumerManifestSHA256 = [32]byte{} },
	} {
		p := pending
		edit(&p)
		bad := committed
		bad.UserAnonymize = &p
		if bad.Validate() == nil {
			t.Fatal("receipt accepted a manufactured cleanup state or an invalid transition")
		}
	}
	unknown := identity.CommandResult{Binding: s.Binding, Outcome: identity.CommitOutcomeUnknown}
	if err := unknown.Validate(); err != nil {
		t.Fatal("original outcome must be recoverable without an unproved receipt", err)
	}
	unknown.UserAnonymize = &pending
	if unknown.Validate() == nil {
		t.Fatal("unknown commit disclosed a pending cascade without authoritative evidence")
	}
	mixed := committed
	mixed.Revocation = &identity.RevocationOutcome{}
	if mixed.Validate() == nil {
		t.Fatal("anonymization receipt admitted another operation's result")
	}
}

func TestUserAnonymizeConsumersIncludeLocaleAndDoNotAlias(t *testing.T) {
	// This ordered set is the identity_anonymize row in LIFECYCLE_CONSUMERS.md.
	want := strings.Fields(`identity/session identity/session/valkey identity/password identity/email
		identity/phone identity/otp identity/mfa webauthn passkey identity/oauth identity/oauth/onetap
		identity/oauth/proxy identity/apikey identity/apikey/valkey identity/impersonation identity/i18n
		organization sso scim scim/organization oauth-server oauth-server/oidc identity/risk
		identity/delivery authorization authorization/valkey capability/postgres audit`)
	consumers := identity.UserAnonymizeConsumers()
	if !slices.Equal(consumers, want) {
		t.Fatal("anonymization did not retain the exact ordered manifest")
	}
	first := consumers[0]
	consumers[0] = "other"
	if identity.UserAnonymizeConsumers()[0] != first {
		t.Fatal("consumer changed the canonical manifest by mutating a returned copy")
	}
}

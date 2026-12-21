package passwordpostgres

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func currentAddressOriginalFixture(t *testing.T) *emailCurrentAddressInvocation {
	t.Helper()
	request, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	r := kernel.RecipientRecord{Query: kernel.RecipientQuery{TenantID: "tenant", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: "old@example.test", Eligibility: kernel.RecipientVerified}, User: identity.User{ID: "user", TenantID: "tenant", Status: identity.StatusActive, Version: 3}, Identifier: identity.Identifier{ID: "old", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: "old@example.test", Verified: true, Primary: true, Version: 4}, Verification: identity.Verification{IdentifierID: "old", State: identity.VerificationVerified, VerifiedAt: now.Add(-time.Hour), Version: 5}, UserAuthorityVersion: 6, IdentifierAuthorityVersion: 7, CredentialAuthorityVersion: 8, ObservedAt: now}
	v := &emailCurrentAddressInvocation{original: kernel.CurrentAddressChangeConfirmationIntent{RequestCommandID: request, Previous: r, CandidateIntent: [32]byte{9}}, candidate: "candidate"}
	if _, err := kernel.CurrentAddressChangeConfirmationFields(v.original); err != nil {
		t.Fatal("invalid original snapshot fixture", err)
	}
	return v
}

func TestCurrentAddressStoredCustodyRetainsExactOriginalSnapshot(t *testing.T) {
	v := currentAddressOriginalFixture(t)
	wire, err := json.Marshal(v.stored())
	if err != nil {
		t.Fatal(err)
	}
	var stored emailCurrentAddressStored
	if err = json.Unmarshal(wire, &stored); err != nil {
		t.Fatal(err)
	}
	restored, err := stored.restore()
	if err != nil || restored.original != v.original || restored.candidate != v.candidate {
		t.Fatal("original previous address, epochs or intent changed", err)
	}
	for _, mutate := range []func(*emailCurrentAddressStored){
		func(s *emailCurrentAddressStored) { s.Intent = [32]byte{} },
		func(s *emailCurrentAddressStored) { s.RequestCommandID = "invalid" },
		func(s *emailCurrentAddressStored) { s.Candidate = s.Identifier.ID },
		func(s *emailCurrentAddressStored) { s.Identifier.Primary = false },
		func(s *emailCurrentAddressStored) { s.Identifier.Verified = false },
		func(s *emailCurrentAddressStored) { s.Verification.State = identity.VerificationPending },
		func(s *emailCurrentAddressStored) { s.User.Status = identity.StatusSuspended },
		func(s *emailCurrentAddressStored) { s.CredentialAuthorityVersion = 0 },
	} {
		changed := stored
		mutate(&changed)
		if got, err := changed.restore(); err == nil || got != nil {
			t.Fatal("invalid original snapshot acquired selected scope")
		}
	}
}

func TestCurrentAddressChallengeCannotAliasPendingAttachment(t *testing.T) {
	v := currentAddressOriginalFixture(t)
	c := EmailManagementConfig{}
	c.Issuer.Crypto.Issuer = "https://identity.test"
	c.Issuer.Audience = "email-change"
	p := &emailManagementPhase{service: &EmailManagementService{config: func() EmailManagementConfig { return c }, currentAddress: &emailCurrentAddressProfile{delivery: SignupDeliveryConfig{Endpoint: "https://identity.test/old", Locales: []string{"en"}}}}, currentAddress: v}
	p.link.IssuedAt = v.original.Previous.ObservedAt
	p.link.ExpiresAt = p.link.IssuedAt.Add(time.Minute)
	payload, err := p.outputPayload()
	if err != nil || payload.Resource != "old" || payload.Subject != "user" || payload.Operation != "identity.email.change-request" || payload.CorrelationID != string(v.original.RequestCommandID) || payload.MaxUses != 1 || payload.Bearer || len(payload.Caveats) != 9 || payload.Caveats["email.profile"] != "management-current-address-v1" {
		t.Fatal("old challenge changed original scope or issued new-address authority", err)
	}
	event, before, after := p.lifecycle()
	if event != "email.change-requested.v1" || before != 4 || after != 4 || p.deliveryIdentifier() != "old" || p.deliveryAddress() != "old@example.test" || p.deliveryPurpose() != "identity.email.current-address-confirmation" || p.deliveryConfig().Endpoint != "https://identity.test/old" {
		t.Fatal("old challenge aliased pending attachment or new recipient")
	}
	ops := p.FeatureOperations()
	if !slices.Equal(ops, []identity.FeatureOperation{kernel.CurrentAddressChangeRequestOperation(), kernel.CurrentAddressChangeConfirmationOperation()}) {
		t.Fatal("selected owner exposed unrelated schemas")
	}
	v.confirmation = true
	if _, _, after := p.lifecycle(); after != 1 || p.deliveryPurpose() != "identity.email.verification-request" {
		t.Fatal("continuation lost existing pending-attachment lifecycle")
	}
}

func TestCurrentAddressIntentCommitmentBindsCandidateCallbackAndOriginalProof(t *testing.T) {
	admission, binding := currentAddressPrimaryFixture(t, kernel.CurrentAddressChangeRequestOperation())
	fields := []identity.FeatureField{{Name: "email-attachment.identifier", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "candidate"}}, {Name: "email.management.callback", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "https://identity.test/done"}}}
	command, err := admission.Command(binding, fields)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	original, err := currentAddressCommitment(spec)
	if err != nil || original == ([32]byte{}) {
		t.Fatal(err)
	}
	for _, name := range []string{"email-attachment.identifier", "email.management.callback", "email.primary.proof.digest"} {
		changed := spec
		changed.Fields = slices.Clone(spec.Fields)
		found := false
		for i, f := range changed.Fields {
			if f.Name != name {
				continue
			}
			if f.Value.Kind == identity.FeatureBytes {
				changed.Fields[i].Value.Bytes = []byte{1}
			} else {
				changed.Fields[i].Value.Text += "-other"
			}
			found = true
		}
		if !found {
			t.Fatal("fixture did not bind", name)
		}
		digest, err := currentAddressCommitment(changed)
		if err != nil || digest == original {
			t.Fatal("changed native intent retained commitment", name, err)
		}
	}
}

func TestCurrentAddressUnselectedOutputBytesRemainLegacy(t *testing.T) {
	type legacyOutput struct {
		Schema                     uint8
		Spec                       identity.FeatureCommandSpec
		IssuedAt, ExpiresAt        time.Time
		TokenGeneration            uint64
		Risk                       emailManagementStoredRisk
		Issuance                   signupStoredIssuance
		IssuanceWire, DeliveryWire []byte
	}
	old, err := json.Marshal(legacyOutput{})
	if err != nil {
		t.Fatal(err)
	}
	current, err := json.Marshal(emailManagementOutput{})
	if err != nil || !slices.Equal(old, current) {
		t.Fatal("unselected encrypted plaintext framing changed", err)
	}
	primary := &EmailPrimarySource{config: EmailPrimaryConfig{Action: "identity.email.change-request"}}
	p := &emailManagementPhase{service: &EmailManagementService{primary: primary, config: func() EmailManagementConfig { return EmailManagementConfig{} }}}
	if !reflect.DeepEqual(p.FeatureOperations(), []identity.FeatureOperation{emailPrimaryOperation(primary.config.Action)}) {
		t.Fatal("legacy owner gained selected schemas without opt-in")
	}
}

package email_test

import (
	"testing"
	"time"

	email "github.com/faustbrian/go-identity/email"
)

func managedCurrentAddressFixture(t testing.TB) (email.RegistrationVerificationConfig, email.ManagedVerificationSpec) {
	t.Helper()
	c, s := managedVerificationFixture(t)
	s.Binding.OperationID = "identity.email.change-request"
	s.Binding.SchemaID = "identity.email.change-request.current-confirm-v1"
	s.ChangeProfile = email.ChangeProfile{CurrentAddress: email.RequirePrimaryAddress, Sessions: email.InvalidateIdentifierSessions}
	s.Previous = email.PreviousAddress{ID: "old-primary", CanonicalAddress: "old@example.test", IdentifierVersion: 7, VerificationVersion: 6, Primary: true}
	return c, s
}

func TestManagedCurrentAddressConfirmationRetainsCandidateProofScope(t *testing.T) {
	c, s := managedCurrentAddressFixture(t)
	policy, err := email.NewManagedVerificationPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := policy.Payload(s)
	if err != nil {
		t.Fatal("selected same-Work continuation cannot issue its pending candidate proof", err)
	}
	if payload.Operation != "identity.identifier.verify" || payload.Resource != string(s.IdentifierID) || payload.Subject != string(s.Binding.UserID) || payload.Tenant != string(s.Binding.TenantID) || payload.CorrelationID != s.Binding.CorrelationID || payload.Caveats["email.profile"] != "management-v1" || payload.Caveats["email.confirm_operation"] != "identity.email.change-confirm" {
		t.Fatal("current-address continuation became another proof or subject")
	}
	grant := registrationGrant(t, payload)
	if policy.Authorize(grant, s, s.IssuedAt) != nil || policy.Authorize(grant, s, s.ExpiresAt.Add(-time.Nanosecond)) != nil || policy.Authorize(grant, s, s.ExpiresAt) == nil {
		t.Fatal("selected candidate proof lost its exact original scope or exclusive expiry")
	}
	selectedFamily, err := policy.PayloadWithSupersession(s)
	if err != nil || policy.Authorize(registrationGrant(t, selectedFamily), s, s.IssuedAt) != nil {
		t.Fatal("selected continuation lost existing managed supersession custody", err)
	}
	for name, mutate := range map[string]func(*email.ManagedVerificationSpec){
		"legacy schema": func(s *email.ManagedVerificationSpec) { s.Binding.SchemaID = "identity.email.change-request.native-v1" },
		"old challenge schema": func(s *email.ManagedVerificationSpec) {
			s.Binding.SchemaID = "identity.email.change-request.current-address-v1"
		},
		"candidate": func(s *email.ManagedVerificationSpec) {
			s.IdentifierID = "other-candidate"
			s.Binding.RecordID = string(s.IdentifierID)
		},
		"old address":              func(s *email.ManagedVerificationSpec) { s.Previous.ID = "other-old" },
		"old address version":      func(s *email.ManagedVerificationSpec) { s.Previous.IdentifierVersion++ },
		"old verification version": func(s *email.ManagedVerificationSpec) { s.Previous.VerificationVersion++ },
		"tenant":                   func(s *email.ManagedVerificationSpec) { s.Binding.TenantID = "foreign-tenant" },
		"actor":                    func(s *email.ManagedVerificationSpec) { s.Binding.ActorID = "foreign-actor" },
		"session":                  func(s *email.ManagedVerificationSpec) { s.SessionVersion++ },
		"callback":                 func(s *email.ManagedVerificationSpec) { s.Payload.Redirect.RawQuery = "state=other" },
		"renewed expiry":           func(s *email.ManagedVerificationSpec) { s.ExpiresAt = s.ExpiresAt.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := s
			mutate(&changed)
			if policy.Authorize(grant, changed, s.IssuedAt) == nil {
				t.Fatal("selected proof borrowed different original intent")
			}
		})
	}
	c.CurrentBindingKeyVersion = 2
	c.RetainedBindingKeys[2] = [32]byte{43}
	rotated, err := email.NewManagedVerificationPolicy(c)
	if err != nil || rotated.Authorize(grant, s, s.IssuedAt) != nil {
		t.Fatal("selected original binding key was replaced during rotation", err)
	}
}

func TestManagedCurrentAddressConfirmationCannotSelectOtherOrigins(t *testing.T) {
	c, s := managedCurrentAddressFixture(t)
	policy, err := email.NewManagedVerificationPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*email.ManagedVerificationSpec){
		"verification-send": func(s *email.ManagedVerificationSpec) {
			s.Binding.OperationID = "identity.email.verification-send"
			s.Previous = email.PreviousAddress{}
			s.ChangeProfile = email.ChangeProfile{}
		},
		"new-address confirmation": func(s *email.ManagedVerificationSpec) { s.Binding.OperationID = "identity.email.change-confirm" },
		"old challenge": func(s *email.ManagedVerificationSpec) {
			s.Binding.SchemaID = "identity.email.change-request.current-address-v1"
		},
		"future schema":    func(s *email.ManagedVerificationSpec) { s.Binding.SchemaVersion++ },
		"missing previous": func(s *email.ManagedVerificationSpec) { s.Previous = email.PreviousAddress{} },
		"sole nonprimary": func(s *email.ManagedVerificationSpec) {
			s.ChangeProfile.CurrentAddress = email.PrimaryOrSoleVerifiedAddress
			s.Previous.Primary = false
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := s
			mutate(&changed)
			if _, err := policy.Payload(changed); err == nil {
				t.Fatal("selected continuation admitted an unsupported origin or previous address")
			}
		})
	}
}

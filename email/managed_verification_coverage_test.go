package email_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-identifier/v2"
	email "github.com/faustbrian/go-identity/email"
)

func TestManagedVerificationRefusesUnboundPayloads(t *testing.T) {
	t.Parallel()
	c, s := managedVerificationFixture(t)
	policy, err := email.NewManagedVerificationPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	var absent *email.ManagedVerificationPolicy
	if _, err := absent.PayloadWithSupersession(s); !errors.Is(err, email.ErrInvalidVerification) {
		t.Error("a nil policy issued a supersession payload", err)
	}
	unknown := s
	unknown.Binding.OperationID = "identity.email.unknown"
	if _, err := policy.PayloadWithSupersession(unknown); !errors.Is(err, email.ErrInvalidVerification) {
		t.Error("an unknown operation issued a supersession payload", err)
	}
	profile, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "mailboxes", Version: 3, Unicode: identifier.UnicodeNormalizationNFC, MaximumBytes: 512})
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		// A canonical value over the 254-byte mailbox bound.
		"oversized mailbox": strings.Repeat("a", 250) + "@example.test",
		// A canonical value the address owner does not produce.
		"not a mailbox": "not-a-mailbox",
	} {
		canonical, err := identifier.Normalize(identifier.Input(value), profile)
		if err != nil {
			t.Fatal(err)
		}
		bad := s
		bad.Payload.CanonicalAddress = canonical
		if _, err := policy.Payload(bad); !errors.Is(err, email.ErrInvalidVerification) {
			t.Errorf("%s: issued: %v", name, err)
		}
	}
	// A plain verification send carries no change profile or previous
	// address.
	withChange := s
	withChange.Previous = email.PreviousAddress{ID: "old-primary", CanonicalAddress: "old@example.test", IdentifierVersion: 1, VerificationVersion: 1, Primary: true}
	if _, err := policy.Payload(withChange); !errors.Is(err, email.ErrInvalidVerification) {
		t.Error("a verification send carried a previous address", err)
	}
	// A resend names its predecessor family: a grant issued without one does
	// not authorize it.
	legacy, err := policy.Payload(s)
	if err != nil {
		t.Fatal(err)
	}
	resend := s
	resend.Binding.SchemaID = "identity.email.verification-send.resend-v1"
	if err := policy.Authorize(registrationGrant(t, legacy), resend, s.IssuedAt); !errors.Is(err, email.ErrInvalidVerification) {
		t.Error("a resend was authorized by a grant without its family", err)
	}
}

// The current-address continuation consumes the old primary's proof, so a
// previous address that is not primary never issues one, even under the
// profile that otherwise admits a sole verified address.
func TestManagedCurrentAddressContinuationRequiresPrimary(t *testing.T) {
	t.Parallel()
	c, s := managedCurrentAddressFixture(t)
	policy, err := email.NewManagedVerificationPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Payload(s); err != nil {
		t.Fatal("the primary continuation was refused", err)
	}
	s.ChangeProfile.CurrentAddress = email.PrimaryOrSoleVerifiedAddress
	s.Previous.Primary = false
	if _, err := policy.Payload(s); !errors.Is(err, email.ErrInvalidVerification) {
		t.Fatal("a non-primary previous address issued a current-address continuation", err)
	}
}

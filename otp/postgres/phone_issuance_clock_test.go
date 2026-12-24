package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// TestPhoneEnrollmentCaptureJudgesSessionAcrossClocks captures a phone
// enrollment send at database instants trailing and leading the application
// clock that stamped the original password session. Within
// identity.MaximumStampLead both are captured; a session stamped further
// ahead is refused.
func TestPhoneEnrollmentCaptureJudgesSessionAcrossClocks(t *testing.T) {
	codec, draft, spec, _, authority := phoneEnrollmentIssuanceFixture(t)
	native, _, _, _ := nativeSessionFixture(t)
	native.Codec = codec
	challenge, _ := draft.Bindings()
	candidate := kernel.PhoneEnrollmentIntent{Change: identity.IdentifierChange{
		TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID, ID: identity.IdentifierID(spec.Binding.RecordID),
		Action: identity.IdentifierAttach, Kind: identity.IdentifierPhone, CanonicalValue: "+12025550123",
		NormalizationProfile: "identity.phone.e164-ascii-v1.metadata-v9.0.40", NormalizationVersion: 1,
		ExpectedUserVersion: 9, ExpectedAuthorityVersion: authority.IdentifierAuthorityVersion,
	}}
	issuer, err := NewPhoneEnrollmentIssuer(PhoneEnrollmentIssuerConfig{Store: native.ContributorConfig, Session: *native.Session, Delivery: issuanceDeliveryOwner(t), Policy: challenge.Policy, TemplateID: "otp-code", TemplateVersion: 1, ProviderVersion: 1, LocaleChain: []string{"en"}, Templates: preparedSendTemplates("{{.code}}")})
	if err != nil {
		t.Fatal(err)
	}
	flow, _ := challenge.Continuation.Bindings()
	original, _ := flow.Authorization.AuthenticatedSession()
	stamped, _ := original.Bindings()
	for _, tc := range []struct {
		name     string
		ahead    time.Duration
		captured bool
	}{
		{"application 2s ahead", 2 * time.Second, true},
		{"application 100ms behind", -100 * time.Millisecond, true},
		{"application beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := stamped.IssuedAt.Add(-tc.ahead).UTC().Truncate(time.Microsecond)
			_, err := issuer.CaptureInput(context.Background(), spec.Binding, candidate, original, at, at.Add(30*time.Second))
			if (err == nil) != tc.captured {
				t.Fatal("phone enrollment capture across clocks", tc.ahead, err)
			}
		})
	}
}

package passwordpostgres

import (
	"bytes"
	"context"
	"math"
	"net/url"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capability "github.com/faustbrian/go-capability/v2"
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/password"
)

// skewGrantCase is one database-stamped grant verified on the application
// clock through verifyDatabaseStampedGrant with its owner's Authorize.
type skewGrantCase struct {
	name      string
	payload   capability.Payload
	authorize func(capability.Grant, time.Time) error
}

func skewGrantCases(t *testing.T) []skewGrantCase {
	t.Helper()
	issued := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// Password reset and email-OTP reset share ResetProfile.Authorize.
	reset, err := password.NewResetProfile(password.ResetProfileConfig{Issuer: "https://identity.test", Audience: "password-reset", MaximumLifetime: 30 * time.Minute, Callbacks: []string{"https://identity.test/reset/confirmed"}, CurrentBindingKeyVersion: 1, RetainedBindingKeys: map[uint32][32]byte{1: {97}}})
	if err != nil {
		t.Fatal(err)
	}
	origin := password.ResetGrantSpec{TenantID: "tenant", UserID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", CredentialID: "password-credential", CredentialVersion: math.MaxUint64, CredentialAuthorityVersion: 5, UserAuthorityVersion: 6, IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", IdentifierVersion: 7, OriginCommandID: command, RecoveryPath: auth.RecoveryPathEmail, CallbackURL: "https://identity.test/reset/confirmed", IssuedAt: issued, ExpiresAt: issued.Add(30 * time.Minute)}
	resetPayload, err := reset.Payload(origin)
	if err != nil {
		t.Fatal(err)
	}
	resetPayload.ID = "synthetic-reset-grant"
	// Registration verification (signup delivery).
	profile, _ := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "mailboxes", Version: 3, Unicode: identifier.UnicodeNormalizationNFC, MaximumBytes: 512})
	address := email.AddressPolicy{MaximumBytes: 512, Canonicalization: profile, PreserveDisplay: true}
	parser, err := email.NewAddressParser(address)
	if err != nil {
		t.Fatal(err)
	}
	mailbox, err := parser.Parse("user@example.test")
	if err != nil {
		t.Fatal(err)
	}
	flow, _ := identity.NewPreAuthTransactionID()
	b := identity.CommandBinding{CommandID: command, TenantID: "tenant", AnonymousFlowID: string(flow), ActorID: "ingress", ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.password.signup", SchemaID: "password-signup", SchemaVersion: 1, PolicyID: "signup", PolicyVersion: 2, CorrelationID: string(command)}
	redirect, err := url.Parse("https://app.example.test/verified?state=selected")
	if err != nil {
		t.Fatal(err)
	}
	registration, err := email.NewRegistrationVerificationPolicy(email.RegistrationVerificationConfig{Address: address, Issuer: "https://issuer.example.test", Audience: "email", MaximumLifetime: time.Hour, Redirects: []string{redirect.String()}, CurrentBindingKeyVersion: 1, RetainedBindingKeys: map[uint32][32]byte{1: {42}}})
	if err != nil {
		t.Fatal(err)
	}
	spec := email.RegistrationVerificationSpec{Binding: b, IdentifierID: "01K70ZJ34CWYGBDM2PWQX65QJ5", IdentifierVersion: 1, VerificationVersion: 1, Payload: email.CapabilityPayload{TenantID: b.TenantID, SubjectID: "01K70ZJ34CWYGBDM2PWQX65QJ5", CanonicalAddress: mailbox.Canonical(), Purpose: "identity.identifier.verify", Redirect: *redirect, Version: 1}, IssuedAt: issued, ExpiresAt: issued.Add(time.Hour)}
	registrationPayload, err := registration.Payload(spec)
	if err != nil {
		t.Fatal(err)
	}
	registrationPayload.ID = "01K70ZJ34CWYGBDM2PWQX65QJ6"
	return []skewGrantCase{
		{"password reset", resetPayload, func(g capability.Grant, at time.Time) error { return reset.Authorize(g, origin, at) }},
		{"registration verification", registrationPayload, func(g capability.Grant, at time.Time) error { return registration.Authorize(g, spec, at) }},
	}
}

func skewGrantToken(t *testing.T, p capability.Payload) (string, *capability.KeySet) {
	t.Helper()
	key := bytes.Repeat([]byte{9}, 32)
	signer, err := capability.NewHMACSHA256Signer("signing", key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(key)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: p.Issuer, ID: "signing", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(context.Background(), p, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return wire, keys
}

// The payload skew extends capability.Verify's expiry as well as its
// not-before, so a grant expired by less than the skew still verifies. The
// owner's Authorize at grantInstant must refuse it: dropping it, or running
// it before or instead of Verify, must fail this test.
func TestVerifyDatabaseStampedGrantRefusesExpiredGrantWithinTheSkew(t *testing.T) {
	for _, tc := range skewGrantCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			wire, keys := skewGrantToken(t, tc.payload)
			expired := tc.payload.ExpiresAt.Add(2 * time.Second)
			if _, err := capability.Verify(context.Background(), wire, keys, capability.VerifyOptions{Issuer: tc.payload.Issuer, Now: expired, Skew: crossClockVerifySkew, Limits: capability.DefaultLimits()}); err != nil {
				t.Fatal("precondition: the payload skew no longer covers this expiry", err)
			}
			if _, err := verifyDatabaseStampedGrant(context.Background(), wire, keys, tc.payload.Issuer, expired, tc.authorize); err == nil {
				t.Fatal("grant expired 2s ago was admitted through the verification skew")
			}
			// A grant stamped 2s ahead of the application clock is admitted.
			ahead := tc.payload.IssuedAt.Add(-2 * time.Second)
			if _, err := verifyDatabaseStampedGrant(context.Background(), wire, keys, tc.payload.Issuer, ahead, tc.authorize); err != nil {
				t.Fatal("grant stamped within the maximum lead was refused", err)
			}
			// One stamped beyond the lead is refused.
			beyond := tc.payload.IssuedAt.Add(-identity.MaximumStampLead - time.Second)
			if _, err := verifyDatabaseStampedGrant(context.Background(), wire, keys, tc.payload.Issuer, beyond, tc.authorize); err == nil {
				t.Fatal("grant stamped beyond the maximum lead was admitted")
			}
		})
	}
}

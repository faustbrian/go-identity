package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func otpActiveOutputObservation(t *testing.T, verify bool) (UserAnonymizeCascadeScope, identity.CommandID, string, commandObservation) {
	t.Helper()
	op := otpActiveOutputOperation(verify)
	scope, original, factor, observed := totpStepUpOutputObservation(t, "", "", op)
	binding, _, err := decodeObservedScope(observed.scope)
	if err != nil {
		t.Fatal(err)
	}
	declaration, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
	if err != nil {
		t.Fatal(err)
	}
	if !verify {
		declaration.Lifecycle.EventType = "otp.sent.v1"
	}
	observed.declaration, err = encodeFeaturePlan(binding, [32]byte(observed.fingerprint), declaration)
	if err != nil {
		t.Fatal(err)
	}
	final := declaration
	if verify {
		final.OTP = &OTPAttemptPlan{AttemptID: "BAQEBAQEBAQEBAQEBAQEBA", AttemptFingerprint: [32]byte{1}, FingerprintKeyVersion: 1, ChallengeID: "BQUFBQUFBQUFBQUFBQUFBQ", ScopeDigest: [32]byte{2}, DigestKeyVersion: 1, ExpectedVersion: 1, Mode: OTPConsume}
		final.Contributors = append(final.Contributors, otpDescriptor())
	} else {
		final.Delivery = deliveryTestPlan()
		final.Contributors = append(final.Contributors, final.Delivery.Contributor)
	}
	observed.plan, err = encodeFeaturePlan(binding, [32]byte(observed.fingerprint), final)
	if err != nil {
		t.Fatal(err)
	}
	return scope, original, factor, observed
}

func TestUserAnonymizeOTPActiveOutputAcceptsOriginalNativeFinalDeclaration(t *testing.T) {
	for _, verify := range []bool{false, true} {
		scope, original, factor, observed := otpActiveOutputObservation(t, verify)
		if err := validateOTPActiveOutputOrigin(scope, original, factor, observed); err != nil {
			t.Fatal("native final declaration rejected", verify, err)
		}
		for _, mutate := range []func(*commandObservation){
			func(o *commandObservation) { o.state = new("pending") },
			func(o *commandObservation) { o.state = new("aborted"); o.class = new("denied") },
			func(o *commandObservation) { o.declaration = nil },
			func(o *commandObservation) { o.result = nil },
			func(o *commandObservation) { o.retired = true },
		} {
			bad := observed
			mutate(&bad)
			if err := validateOTPActiveOutputOrigin(scope, original, factor, bad); err == nil {
				t.Fatal("unproved original accepted")
			}
		}
		other := scope
		other.UserID = "another-user"
		if err := validateOTPActiveOutputOrigin(other, original, factor, observed); err == nil {
			t.Fatal("foreign subject accepted")
		}
	}
}

func TestUserAnonymizeOTPActiveOutputRejectsAdjacentAndNonterminalOrigins(t *testing.T) {
	op := otpActiveOutputOperation(false)
	scope, original, factor, observed := totpStepUpOutputObservation(t, "", "", op)
	// The declaration has no delivery/attempt; a completed send must retain
	// its separately admitted delivery plan, rather than pretending it is TOTP.
	if err := validateOTPActiveOutputOrigin(scope, original, factor, observed); err == nil {
		t.Fatal("active send without committed delivery plan was accepted")
	}
	op = otpActiveOutputOperation(true)
	scope, original, factor, observed = totpStepUpOutputObservation(t, "", "", op)
	if err := validateOTPActiveOutputOrigin(scope, original, factor, observed); err == nil {
		t.Fatal("active verify without committed OTP attempt was accepted")
	}
	for _, operation := range []identity.FeatureOperation{totpStepUpOutputOperation(), otpEnrollmentOutputOperation()} {
		s, id, f, o := totpStepUpOutputObservation(t, "", "", operation)
		if _, ok := errors.AsType[identity.ConflictError](validateOTPActiveOutputOrigin(s, id, f, o)); !ok {
			t.Fatal("adjacent original was not rejected")
		}
	}
}

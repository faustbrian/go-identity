package identitytest_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/identitytest"
)

func newOwnedOTPCapture(t *testing.T) (identitytest.OTPCapture, identitytest.TestInstanceID) {
	t.Helper()
	capture, err := identitytest.NewOTPCapture(t, otpCaptureConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	id, err := capture.InstanceID()
	if err != nil {
		t.Fatal(err)
	}
	return capture, id
}

// sendCaptured sends through the capture's own native sender, which the
// capture closes at test cleanup.
func sendCaptured(t *testing.T, capture identitytest.OTPCapture, a delivery.Attempt) {
	t.Helper()
	//glippy:ignore resource-not-closed -- the OTPCapture owns this sender and closes it at test cleanup.
	sender, err := capture.Sender()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sender.Send(t.Context(), a); err != nil {
		t.Fatal(err)
	}
}

func TestIdentitytestOtpGetReturnsExactlyOneOwnedCode(t *testing.T) {
	capture, _ := newOwnedOTPCapture(t)
	other, _ := newOwnedOTPCapture(t)
	signin := otpCaptureAttempt(delivery.MessagePurposeOTPSignin)
	signin.Body = "482913"
	sendCaptured(t, capture, signin)
	notice := otpCaptureAttempt("security-notification")
	notice.Body = "777777"
	sendCaptured(t, capture, notice)
	foreign := otpCaptureAttempt(delivery.MessagePurposeOTPSignin)
	foreign.Body = "111111"
	sendCaptured(t, other, foreign)

	got, err := capture.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: signin.Recipient})
	if err != nil || !got.Found {
		t.Fatal("owned captured OTP not found", err)
	}
	if code, err := got.OTP.Code(); err != nil || code != "482913" {
		t.Fatal("lookup did not return the owned code", err)
	}
	if got.OTP.Purpose() != delivery.MessagePurposeOTPSignin || !got.OTP.ExpiresAt().Equal(signin.ValidUntil) || got.OTP.ExpiresAt().Location() != time.UTC {
		t.Fatal("captured OTP lost its registered purpose or UTC expiry")
	}
	byPurpose, err := capture.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: signin.Recipient, Purpose: delivery.MessagePurposeOTPSignin})
	if err != nil || !byPurpose.Found {
		t.Fatal("explicit purpose did not select the code", err)
	}
	if code, err := other.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: signin.Recipient}); err != nil || !code.Found {
		t.Fatal("second instance lost its own code", err)
	} else if value, _ := code.OTP.Code(); value != "111111" {
		t.Fatal("lookup crossed capture instances")
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", got, got.OTP, got), "482913") {
		t.Fatal("result formatting disclosed the OTP")
	}
}

func TestIdentitytestOtpGetReportsExplicitAbsence(t *testing.T) {
	capture, _ := newOwnedOTPCapture(t)
	notice := otpCaptureAttempt("security-notification")
	notice.Body = "777777"
	sendCaptured(t, capture, notice)
	reset := otpCaptureAttempt(delivery.MessagePurposeOTPPasswordReset)
	reset.Body = "246810"
	sendCaptured(t, capture, reset)
	for name, req := range map[string]identitytest.IdentitytestOtpGetRequest{
		"other recipient": {Identifier: "someone@example.invalid"},
		"other purpose":   {Identifier: reset.Recipient, Purpose: delivery.MessagePurposeOTPSignin},
		"case differs":    {Identifier: strings.ToUpper(reset.Recipient)},
	} {
		got, err := capture.IdentitytestOtpGet(t.Context(), req)
		if err != nil || got.Found || got.OTP != (identitytest.CapturedOTP{}) {
			t.Fatalf("%s: absence was not an explicit empty result: %v", name, err)
		}
	}
	if count, err := capture.IdentitytestOtpClear(t.Context(), identitytest.IdentitytestOtpClearRequest{InstanceID: mustInstance(t, capture)}); err != nil || count.ClearedCount != 1 {
		t.Fatal(err)
	}
	if got, err := capture.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: reset.Recipient}); err != nil || got.Found {
		t.Fatal("cleared OTP was still returned", err)
	}
}

func TestIdentitytestOtpGetFailsClosed(t *testing.T) {
	capture, _ := newOwnedOTPCapture(t)
	first := otpCaptureAttempt(delivery.MessagePurposeOTPSignin)
	first.Body = "123456"
	sendCaptured(t, capture, first)
	second := first
	second.Body = "654321"
	sendCaptured(t, capture, second)
	if got, err := capture.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: first.Recipient}); !errors.As(err, new(identity.ConflictError)) || got.Found {
		t.Fatal("ambiguous captures did not fail closed")
	}

	rich, _ := newOwnedOTPCapture(t)
	templated := otpCaptureAttempt(delivery.MessagePurposeOTPSignin)
	templated.Body = "Your code is 123456"
	sendCaptured(t, rich, templated)
	if got, err := rich.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: templated.Recipient}); !errors.As(err, new(identity.ConflictError)) || got.Found {
		t.Fatal("a body that is not a bare code was guessed instead of refused")
	}

	for name, req := range map[string]identitytest.IdentitytestOtpGetRequest{
		"empty identifier":  {},
		"oversized":         {Identifier: strings.Repeat("a", 513)},
		"non-OTP purpose":   {Identifier: first.Recipient, Purpose: "security-notification"},
		"unregistered otp-": {Identifier: first.Recipient, Purpose: "otp-unregistered"},
	} {
		if _, err := capture.IdentitytestOtpGet(t.Context(), req); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatalf("%s: invalid request accepted: %v", name, err)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := capture.IdentitytestOtpGet(cancelled, identitytest.IdentitytestOtpGetRequest{Identifier: first.Recipient}); !errors.Is(err, context.Canceled) || got.Found {
		t.Fatal("cancelled lookup returned a code")
	}
	var zero identitytest.OTPCapture
	if _, err := zero.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: first.Recipient}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("zero capture accepted a lookup")
	}
}

func TestIdentitytestOtpGetStopsAtCleanup(t *testing.T) {
	var capture identitytest.OTPCapture
	var held identitytest.CapturedOTP
	var recipient string
	t.Run("owner", func(t *testing.T) {
		capture, _ = newOwnedOTPCapture(t)
		a := otpCaptureAttempt(delivery.MessagePurposeOTPSignin)
		a.Body, recipient = "135790", a.Recipient
		sendCaptured(t, capture, a)
		got, err := capture.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: recipient})
		if err != nil || !got.Found {
			t.Fatal(err)
		}
		held = got.OTP
	})
	if _, err := held.Code(); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("a held code outlived its capture cleanup")
	}
	if _, err := capture.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: recipient}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("closed capture served a lookup")
	}
}

func TestIdentitytestOtpGetRefusesExpiredCode(t *testing.T) {
	capture, id := newOwnedOTPCapture(t)
	a := otpCaptureAttempt(delivery.MessagePurposeOTPSignin)
	a.Body, a.ValidUntil = "975310", time.Now().UTC().Add(50*time.Millisecond)
	sendCaptured(t, capture, a)
	time.Sleep(100 * time.Millisecond)
	if got, err := capture.IdentitytestOtpGet(t.Context(), identitytest.IdentitytestOtpGetRequest{Identifier: a.Recipient}); !errors.As(err, new(identity.ConflictError)) || got.Found {
		t.Fatal("an expired captured OTP was returned", err)
	}
	// delivery-capture still returns the expired message; only its code refuses.
	got, err := capture.IdentitytestDeliveryCapture(t.Context(), identitytest.IdentitytestDeliveryCaptureRequest{
		Selector: identitytest.DeliveryIntentSelector{InstanceID: id, Recipient: a.Recipient, Purpose: a.MessagePurpose},
	})
	if err != nil || got.Message.Body != a.Body {
		t.Fatal("expired message was not returned as captured content", err)
	}
	if _, err := got.OTP.Code(); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("expired message's code was usable", err)
	}
}

func TestIdentitytestCaptureRequestsAndResultsRefuseSerialization(t *testing.T) {
	type marshaler interface {
		MarshalJSON() ([]byte, error)
		MarshalText() ([]byte, error)
	}
	for name, v := range map[string]marshaler{
		"otp-get request":          identitytest.IdentitytestOtpGetRequest{Identifier: "fixture@example.invalid"},
		"otp-get result":           identitytest.IdentitytestOtpGetResult{},
		"selector":                 identitytest.DeliveryIntentSelector{Recipient: "fixture@example.invalid"},
		"delivery-capture request": identitytest.IdentitytestDeliveryCaptureRequest{},
		"delivery-capture result":  identitytest.IdentitytestDeliveryCaptureResult{},
		"captured delivery":        identitytest.CapturedDelivery{Body: "secret"},
		"captured OTP":             identitytest.CapturedOTP{},
	} {
		if b, err := v.MarshalJSON(); !errors.Is(err, delivery.ErrSerializationForbidden) || b != nil {
			t.Fatalf("%s allowed JSON serialization", name)
		}
		if b, err := v.MarshalText(); !errors.Is(err, delivery.ErrSerializationForbidden) || b != nil {
			t.Fatalf("%s allowed text serialization", name)
		}
	}
}

func mustInstance(t *testing.T, c identitytest.OTPCapture) identitytest.TestInstanceID {
	t.Helper()
	id, err := c.InstanceID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

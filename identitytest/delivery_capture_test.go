package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestDeliveryCaptureSelectsExactOwnedMessage(t *testing.T) {
	capture, id := newOwnedOTPCapture(t)
	other, otherID := newOwnedOTPCapture(t)
	before := time.Now().UTC()
	notice := otpCaptureAttempt("security-notification")
	notice.Body = "A new device signed in."
	sendCaptured(t, capture, notice)
	signin := otpCaptureAttempt(delivery.MessagePurposeOTPSignin)
	signin.Body = "482913"
	sendCaptured(t, capture, signin)
	sendCaptured(t, other, notice)
	after := time.Now().UTC()

	got, err := capture.IdentitytestDeliveryCapture(t.Context(), identitytest.IdentitytestDeliveryCaptureRequest{
		Selector: identitytest.DeliveryIntentSelector{InstanceID: id, Recipient: notice.Recipient, Purpose: "security-notification"},
	})
	if err != nil {
		t.Fatal("owned message not captured", err)
	}
	m := got.Message
	if m.Channel != delivery.ChannelEmail || m.Recipient != notice.Recipient || m.Body != notice.Body {
		t.Fatal("captured message lost its channel, recipient or body")
	}
	if m.CapturedAt.Location() != time.UTC || m.CapturedAt.Before(before) || m.CapturedAt.After(after) {
		t.Fatal("captured message lacks its UTC capture instant")
	}
	if _, err := got.OTP.Code(); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("a non-OTP message carried an OTP")
	}

	otp, err := capture.IdentitytestDeliveryCapture(t.Context(), identitytest.IdentitytestDeliveryCaptureRequest{
		Selector: identitytest.DeliveryIntentSelector{InstanceID: id, Recipient: signin.Recipient, Purpose: delivery.MessagePurposeOTPSignin},
	})
	if err != nil {
		t.Fatal(err)
	}
	if code, err := otp.OTP.Code(); err != nil || code != "482913" || otp.OTP.Purpose() != delivery.MessagePurposeOTPSignin {
		t.Fatal("OTP message did not carry its captured code", err)
	}

	if _, err := capture.IdentitytestDeliveryCapture(t.Context(), identitytest.IdentitytestDeliveryCaptureRequest{
		Selector: identitytest.DeliveryIntentSelector{InstanceID: otherID, Recipient: notice.Recipient, Purpose: "security-notification"},
	}); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("another instance ID selected owned captures", err)
	}
	if _, err := capture.IdentitytestDeliveryCapture(t.Context(), identitytest.IdentitytestDeliveryCaptureRequest{
		Selector: identitytest.DeliveryIntentSelector{InstanceID: id, Recipient: notice.Recipient, Purpose: "verification"},
	}); !errors.Is(err, delivery.ErrNotFound) {
		t.Fatal("unmatched selector invented a message", err)
	}
	for _, v := range []any{got, got.Message, otp} {
		text := fmt.Sprintf("%v %+v %#v", v, v, v)
		if strings.Contains(text, notice.Body) || strings.Contains(text, "482913") || strings.Contains(text, notice.Recipient) {
			t.Fatal("captured result formatting disclosed content")
		}
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("captured result allowed implicit serialization")
		}
	}
}

func TestIdentitytestDeliveryCaptureFailsClosed(t *testing.T) {
	capture, id := newOwnedOTPCapture(t)
	a := otpCaptureAttempt("security-notification")
	sendCaptured(t, capture, a)
	sendCaptured(t, capture, a)
	if _, err := capture.IdentitytestDeliveryCapture(t.Context(), identitytest.IdentitytestDeliveryCaptureRequest{
		Selector: identitytest.DeliveryIntentSelector{InstanceID: id, Recipient: a.Recipient, Purpose: a.MessagePurpose},
	}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("ambiguous captures did not fail closed", err)
	}

	large, err := identitytest.NewOTPCapture(t, delivery.CaptureConfig{TenantID: "otp-fixture-tenant", MaxAttempts: 2, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	big := otpCaptureAttempt("security-notification")
	big.Body = strings.Repeat("x", 64<<10+1)
	sendCaptured(t, large, big)
	if _, err := large.IdentitytestDeliveryCapture(t.Context(), identitytest.IdentitytestDeliveryCaptureRequest{
		Selector: identitytest.DeliveryIntentSelector{InstanceID: mustInstance(t, large), Recipient: big.Recipient, Purpose: big.MessagePurpose},
	}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("a body over the 64 KiB result bound was returned", err)
	}

	for name, sel := range map[string]identitytest.DeliveryIntentSelector{
		"no instance":       {Recipient: a.Recipient, Purpose: a.MessagePurpose},
		"no recipient":      {InstanceID: id, Purpose: a.MessagePurpose},
		"no purpose":        {InstanceID: id, Recipient: a.Recipient},
		"oversized":         {InstanceID: id, Recipient: strings.Repeat("a", 513), Purpose: a.MessagePurpose},
		"oversized purpose": {InstanceID: id, Recipient: a.Recipient, Purpose: delivery.MessagePurpose(strings.Repeat("p", 513))},
	} {
		if _, err := capture.IdentitytestDeliveryCapture(t.Context(), identitytest.IdentitytestDeliveryCaptureRequest{Selector: sel}); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatalf("%s: invalid selector accepted: %v", name, err)
		}
	}
	var closed identitytest.OTPCapture
	var closedID identitytest.TestInstanceID
	t.Run("owner", func(t *testing.T) {
		closed, closedID = newOwnedOTPCapture(t)
		sendCaptured(t, closed, a)
	})
	if _, err := closed.IdentitytestDeliveryCapture(t.Context(), identitytest.IdentitytestDeliveryCaptureRequest{
		Selector: identitytest.DeliveryIntentSelector{InstanceID: closedID, Recipient: a.Recipient, Purpose: a.MessagePurpose},
	}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("closed capture served a message", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := capture.IdentitytestDeliveryCapture(cancelled, identitytest.IdentitytestDeliveryCaptureRequest{
		Selector: identitytest.DeliveryIntentSelector{InstanceID: id, Recipient: a.Recipient, Purpose: a.MessagePurpose},
	}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled capture read returned content")
	}
}

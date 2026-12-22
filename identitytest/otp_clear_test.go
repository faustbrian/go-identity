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

func TestIdentitytestOtpClearUsesExactOwnedCapture(t *testing.T) {
	first, err := identitytest.NewOTPCapture(t, otpCaptureConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	second, err := identitytest.NewOTPCapture(t, otpCaptureConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	firstID, err := first.InstanceID()
	if err != nil {
		t.Fatal(err)
	}
	secondID, err := second.InstanceID()
	if err != nil || secondID == firstID {
		t.Fatal("capture instances did not retain distinct owned identities")
	}
	firstSender, err := first.Sender()
	if err != nil {
		t.Fatal(err)
	}
	secondSender, err := second.Sender()
	if err != nil {
		t.Fatal(err)
	}
	for _, sender := range []*delivery.CaptureSender{firstSender, secondSender} {
		if _, err := sender.Send(t.Context(), otpCaptureAttempt(delivery.MessagePurposeOTPSignin)); err != nil {
			t.Fatal(err)
		}
	}
	nonOTP := otpCaptureAttempt("security-notification")
	nonOTP.Body = "001234"
	if _, err := firstSender.Send(t.Context(), nonOTP); err != nil {
		t.Fatal(err)
	}
	if result, err := first.IdentitytestOtpClear(t.Context(), identitytest.IdentitytestOtpClearRequest{InstanceID: secondID}); err == nil || result.ClearedCount != 0 {
		t.Fatal("another instance ID cleared owned captures")
	}
	if snapshot, err := firstSender.Snapshot(t.Context()); err != nil || len(snapshot) != 2 {
		t.Fatal("denied instance selection changed capture state")
	}
	result, err := first.IdentitytestOtpClear(t.Context(), identitytest.IdentitytestOtpClearRequest{InstanceID: firstID})
	if err != nil || result.ClearedCount != 1 {
		t.Fatal("clear did not return its exact positive bounded count", err)
	}
	if snapshot, err := firstSender.Snapshot(t.Context()); err != nil || len(snapshot) != 1 || snapshot[0].MessagePurpose != "security-notification" {
		t.Fatal("clear changed non-OTP messages")
	}
	if snapshot, err := secondSender.Snapshot(t.Context()); err != nil || len(snapshot) != 1 {
		t.Fatal("clear crossed fixture isolation")
	}
	if result, err := first.IdentitytestOtpClear(t.Context(), identitytest.IdentitytestOtpClearRequest{InstanceID: firstID}); !errors.Is(err, delivery.ErrNotFound) || result.ClearedCount != 0 {
		t.Fatal("empty repeat invented a positive result")
	}
	if strings.Contains(fmt.Sprintf("%#v", first), nonOTP.Body) {
		t.Fatal("capture fixture formatting disclosed content")
	}
}

func TestIdentitytestOtpClearRetainsCancellationAndCleanup(t *testing.T) {
	var capture identitytest.OTPCapture
	var native *delivery.CaptureSender
	var instance identitytest.TestInstanceID
	t.Run("owner", func(t *testing.T) {
		var err error
		capture, err = identitytest.NewOTPCapture(t, otpCaptureConfiguration())
		if err != nil {
			t.Fatal(err)
		}
		instance, err = capture.InstanceID()
		if err != nil {
			t.Fatal(err)
		}
		//glippy:ignore resource-not-closed -- the capture helper's t.Cleanup closes this sender; the test below proves it.
		native, err = capture.Sender()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := native.Send(t.Context(), otpCaptureAttempt(delivery.MessagePurposeOTPPasswordReset)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if result, err := capture.IdentitytestOtpClear(ctx, identitytest.IdentitytestOtpClearRequest{InstanceID: instance}); !errors.Is(err, context.Canceled) || result.ClearedCount != 0 {
			t.Fatal("cancelled clear did not preserve cancellation identity")
		}
		if snapshot, err := native.Snapshot(t.Context()); err != nil || len(snapshot) != 1 {
			t.Fatal("cancelled clear changed capture state")
		}
	})
	if _, err := native.Snapshot(t.Context()); !errors.Is(err, delivery.ErrUnavailable) {
		t.Fatal("test cleanup did not close the original native capture")
	}
	if result, err := capture.IdentitytestOtpClear(t.Context(), identitytest.IdentitytestOtpClearRequest{InstanceID: instance}); err == nil || result.ClearedCount != 0 {
		t.Fatal("closed helper accepted clearing")
	}
	if _, err := identitytest.NewOTPCapture(nil, otpCaptureConfiguration()); err == nil {
		t.Fatal("capture accepted an absent lifecycle owner")
	}
	if _, err := identitytest.NewOTPCapture(t, delivery.CaptureConfig{}); err == nil {
		t.Fatal("capture accepted invalid native bounds")
	}
	var zero identitytest.OTPCapture
	if result, err := zero.IdentitytestOtpClear(t.Context(), identitytest.IdentitytestOtpClearRequest{InstanceID: instance}); err == nil || result.ClearedCount != 0 {
		t.Fatal("zero fixture accepted clearing")
	}
	var invalid identity.InvalidInputError
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := capture.IdentitytestOtpClear(nil, identitytest.IdentitytestOtpClearRequest{}); !errors.As(err, &invalid) {
		t.Fatal("nil context was not rejected")
	}
}

func otpCaptureConfiguration() delivery.CaptureConfig {
	return delivery.CaptureConfig{TenantID: "otp-fixture-tenant", MaxAttempts: 16, MaxBytes: 8192}
}

func otpCaptureAttempt(purpose delivery.MessagePurpose) delivery.Attempt {
	return delivery.Attempt{TenantID: "otp-fixture-tenant", IntentID: "native-otp-intent-0001", MessagePurpose: purpose, Generation: 1,
		Channel: delivery.ChannelEmail, Recipient: "fixture@example.invalid", Subject: "Localized content", Body: "synthetic-content",
		ContentType: "text/plain", IdempotencyKey: "native-otp-effect-0001", ValidUntil: time.Now().UTC().Add(time.Minute)}
}

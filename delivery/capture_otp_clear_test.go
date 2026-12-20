package delivery

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCaptureClearOTPUsesTypedPurposeNotRenderedContent(t *testing.T) {
	capture, err := NewCaptureSender(captureConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = capture.Close() })
	other, err := NewCaptureSender(captureConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	for _, purpose := range []MessagePurpose{MessagePurposeOTPSignin, MessagePurposeOTPEmailVerification, MessagePurposeOTPPhoneVerification, MessagePurposeOTPPasswordReset, MessagePurposeOTPEmailChange, MessagePurposeOTPMFA, MessagePurposeOTPStepUp} {
		attempt := testAttempt()
		attempt.MessagePurpose, attempt.Body = purpose, "rendered-content-does-not-classify-otp"
		if _, err := capture.Send(t.Context(), attempt); err != nil {
			t.Fatal("typed OTP capture rejected", err)
		}
	}
	var retained []Attempt
	for _, purpose := range []MessagePurpose{"", "verification", "security-notification", "otp-unregistered"} {
		attempt := testAttempt()
		attempt.MessagePurpose, attempt.Body = purpose, "001234"
		retained = append(retained, attempt)
		if _, err := capture.Send(t.Context(), attempt); err != nil {
			t.Fatal("non-OTP capture rejected", err)
		}
	}
	otherAttempt := testAttempt()
	otherAttempt.MessagePurpose = MessagePurposeOTPSignin
	if _, err := other.Send(t.Context(), otherAttempt); err != nil {
		t.Fatal(err)
	}
	if count, err := capture.ClearOTP(t.Context()); err != nil || count != 7 {
		t.Fatal("clear did not select exactly the declared native OTP purposes", err)
	}
	got, err := capture.Snapshot(t.Context())
	if err != nil || !reflect.DeepEqual(got, retained) {
		t.Fatal("clear changed non-OTP, unregistered or unclassified captures")
	}
	if got, err := other.Snapshot(t.Context()); err != nil || len(got) != 1 || got[0].MessagePurpose != MessagePurposeOTPSignin {
		t.Fatal("clear crossed capture-instance isolation")
	}
	if count, err := capture.ClearOTP(t.Context()); err != nil || count != 0 {
		t.Fatal("empty repeat invented cleared captures")
	}
}

func TestCaptureClearOTPPreservesCancellationCloseAndMemoryBudget(t *testing.T) {
	config := captureConfig()
	config.MaxAttempts = 1
	attempt := testAttempt()
	attempt.MessagePurpose = MessagePurposeOTPSignin
	config.MaxBytes = uint32(len(attempt.TenantID) + len(attempt.IntentID) + len(attempt.MessagePurpose) + len(attempt.Recipient) + len(attempt.Subject) + len(attempt.Body) + len(attempt.ContentType) + len(attempt.IdempotencyKey))
	capture, err := NewCaptureSender(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = capture.Close() })
	if _, err := capture.Send(t.Context(), attempt); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if count, err := capture.ClearOTP(ctx); !errors.Is(err, context.Canceled) || count != 0 {
		t.Fatal("cancelled clear changed capture state")
	}
	if snapshot, err := capture.Snapshot(t.Context()); err != nil || len(snapshot) != 1 {
		t.Fatal("cancelled clear discarded payload")
	}
	if count, err := capture.ClearOTP(t.Context()); err != nil || count != 1 {
		t.Fatal("clear failed", err)
	}
	if _, err := capture.Send(t.Context(), attempt); err != nil {
		t.Fatal("clear did not restore the exact native memory/attempt budget", err)
	}
	if err := capture.Close(); err != nil {
		t.Fatal(err)
	}
	if count, err := capture.ClearOTP(t.Context()); !errors.Is(err, ErrUnavailable) || count != 0 {
		t.Fatal("closed capture accepted clearing")
	}
	var zero CaptureSender
	if count, err := zero.ClearOTP(t.Context()); !errors.Is(err, ErrInvalidInput) || count != 0 {
		t.Fatal("zero capture accepted clearing")
	}
}

func TestAttemptMessagePurposeIsOptionalBoundedMetadata(t *testing.T) {
	attempt := testAttempt()
	if err := attempt.Validate(); err != nil {
		t.Fatal("legacy unclassified attempt became invalid")
	}
	for _, purpose := range []MessagePurpose{MessagePurposeOTPSignin, "verification", "otp-unregistered"} {
		attempt.MessagePurpose = purpose
		if err := attempt.Validate(); err != nil {
			t.Fatal("valid native message purpose rejected")
		}
	}
	attempt.MessagePurpose = "otp-signin\n"
	if err := attempt.Validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("malformed purpose metadata was accepted")
	}
}

func TestCaptureClearOTPSerializesWithNativeSend(t *testing.T) {
	capture, err := NewCaptureSender(CaptureConfig{TenantID: "tenant", MaxAttempts: 1024, MaxBytes: 4 << 20})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = capture.Close() })
	var group sync.WaitGroup
	var cleared atomic.Uint32
	group.Go(func() {
		for range 100 {
			count, err := capture.ClearOTP(t.Context())
			if err != nil {
				t.Error("concurrent clear failed", err)
				return
			}
			cleared.Add(count)
		}
	})
	for _, purpose := range []MessagePurpose{MessagePurposeOTPSignin, "security-notification"} {
		group.Go(func() {
			attempt := testAttempt()
			attempt.MessagePurpose = purpose
			for range 100 {
				if _, err := capture.Send(t.Context(), attempt); err != nil {
					t.Error("concurrent capture failed", err)
					return
				}
			}
		})
	}
	group.Wait()
	count, err := capture.ClearOTP(t.Context())
	if err != nil || cleared.Load()+count != 100 {
		t.Fatal("concurrent clear lost or counted OTP attempts twice")
	}
	snapshot, err := capture.Snapshot(t.Context())
	if err != nil || len(snapshot) != 100 {
		t.Fatal("concurrent clear discarded non-OTP attempts")
	}
	for _, attempt := range snapshot {
		if attempt.MessagePurpose != "security-notification" {
			t.Fatal("final clear retained an OTP attempt")
		}
	}
}

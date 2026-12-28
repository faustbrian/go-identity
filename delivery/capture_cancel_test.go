package delivery

import (
	"context"
	"errors"
	"testing"
)

// Each capture call checks the caller's context on entry, after taking the
// lock, and (except ClearOTP) after copying. Cancellation seen at the second
// or third check returns the context error and leaves no captured effect or
// revealed payload.
func TestCaptureCallsHonourCancellationAfterEachCheck(t *testing.T) {
	capture, err := NewCaptureSender(captureConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = capture.Close() })
	for _, after := range []int{2, 3} {
		out, err := capture.Send(&flipContext{Context: context.Background(), after: after}, testAttempt())
		if !errors.Is(err, context.Canceled) || out != (DeliveryResult{}) {
			t.Fatalf("send cancelled at check %d was accepted: %v", after, err)
		}
	}
	if got, err := capture.Snapshot(context.Background()); err != nil || len(got) != 0 {
		t.Fatal("a cancelled send retained an attempt", len(got), err)
	}
	if _, err := capture.Send(context.Background(), testAttempt()); err != nil {
		t.Fatal(err)
	}
	for _, after := range []int{2, 3} {
		if got, err := capture.Snapshot(&flipContext{Context: context.Background(), after: after}); !errors.Is(err, context.Canceled) || got != nil {
			t.Fatalf("snapshot cancelled at check %d revealed attempts: %v", after, err)
		}
		if got, err := capture.Captured(&flipContext{Context: context.Background(), after: after}); !errors.Is(err, context.Canceled) || got != nil {
			t.Fatalf("captured listing cancelled at check %d revealed attempts: %v", after, err)
		}
	}
	if n, err := capture.ClearOTP(&flipContext{Context: context.Background(), after: 2}); !errors.Is(err, context.Canceled) || n != 0 {
		t.Fatal("an OTP clear cancelled after locking cleared", n, err)
	}
	if got, err := capture.Captured(context.Background()); err != nil || len(got) != 1 {
		t.Fatal("cancelled reads changed the capture", len(got), err)
	}
}

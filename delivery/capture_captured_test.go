package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCaptureCapturedRetainsCaptureInstantWithAttempt(t *testing.T) {
	capture, err := NewCaptureSender(captureConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = capture.Close() })
	before := time.Now().UTC()
	first := testAttempt()
	first.MessagePurpose, first.Body = MessagePurposeOTPSignin, "123456"
	second := testAttempt()
	second.MessagePurpose, second.Body = "security-notification", "notice"
	for _, attempt := range []Attempt{first, second} {
		if _, err := capture.Send(t.Context(), attempt); err != nil {
			t.Fatal(err)
		}
	}
	after := time.Now().UTC()
	got, err := capture.Captured(t.Context())
	if err != nil || len(got) != 2 {
		t.Fatal("captured attempts unavailable", err)
	}
	for i, want := range []Attempt{first, second} {
		if got[i].Attempt.Body != want.Body || got[i].Attempt.MessagePurpose != want.MessagePurpose {
			t.Fatal("captured attempts lost their order or content")
		}
		at := got[i].CapturedAt
		if at.Location() != time.UTC || at.Before(before) || at.After(after) {
			t.Fatal("capture instant is not the UTC instant Send retained the attempt")
		}
	}
	if !got[0].CapturedAt.Before(got[1].CapturedAt) && !got[0].CapturedAt.Equal(got[1].CapturedAt) {
		t.Fatal("capture instants are not ordered with their attempts")
	}
	got[0].Attempt.Body = "changed"
	again, err := capture.Captured(t.Context())
	if err != nil || again[0].Attempt.Body != first.Body {
		t.Fatal("caller mutation reached owned capture state")
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", again[0], again[0], again), first.Body) {
		t.Fatal("captured attempt formatting disclosed content")
	}
	if b, err := again[0].MarshalJSON(); !errors.Is(err, ErrSerializationForbidden) || b != nil {
		t.Fatal("captured attempt allowed JSON serialization")
	}
	if b, err := json.Marshal(again); err == nil || strings.Contains(string(b), first.Body) {
		t.Fatal("captured attempts serialized through encoding/json")
	}
	if b, err := again[0].MarshalText(); !errors.Is(err, ErrSerializationForbidden) || b != nil {
		t.Fatal("captured attempt allowed text serialization")
	}
	if v := again[0].LogValue().String(); strings.Contains(v, first.Body) || v != "delivery(redacted)" {
		t.Fatal("captured attempt log value disclosed content")
	}
}

func TestCaptureCapturedConcurrentWithSendAndClear(t *testing.T) {
	config := captureConfig()
	config.MaxAttempts, config.MaxBytes = 1024, 4<<20
	capture, err := NewCaptureSender(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = capture.Close() })
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := range 50 {
				a := testAttempt()
				if (w+i)%2 == 0 {
					a.MessagePurpose = MessagePurposeOTPSignin
				}
				_, _ = capture.Send(t.Context(), a)
				switch i % 3 {
				case 0:
					got, err := capture.Captured(t.Context())
					if err != nil {
						t.Error(err)
						return
					}
					for _, c := range got {
						if c.CapturedAt.IsZero() || c.Attempt.Body != a.Body {
							t.Error("captured attempt lost its instant or content")
							return
						}
					}
				case 1:
					_, _ = capture.ClearOTP(t.Context())
				}
			}
		})
	}
	wg.Wait()
	got, err := capture.Captured(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := capture.Snapshot(t.Context())
	if err != nil || len(snapshot) != len(got) {
		t.Fatal("captured instants and attempts drifted apart under concurrency")
	}
}

func TestCaptureCapturedFollowsClearCloseAndCancellation(t *testing.T) {
	capture, err := NewCaptureSender(captureConfig())
	if err != nil {
		t.Fatal(err)
	}
	otp := testAttempt()
	otp.MessagePurpose = MessagePurposeOTPSignin
	kept := testAttempt()
	kept.Body = "kept"
	for _, attempt := range []Attempt{otp, kept} {
		if _, err := capture.Send(t.Context(), attempt); err != nil {
			t.Fatal(err)
		}
		// Distinct instants make a misaligned clear observable.
		time.Sleep(2 * time.Millisecond)
	}
	original, err := capture.Captured(t.Context())
	if err != nil || len(original) != 2 {
		t.Fatal(err)
	}
	if count, err := capture.ClearOTP(t.Context()); err != nil || count != 1 {
		t.Fatal(err)
	}
	got, err := capture.Captured(t.Context())
	if err != nil || len(got) != 1 || got[0].Attempt.Body != "kept" || !got[0].CapturedAt.Equal(original[1].CapturedAt) {
		t.Fatal("clear did not keep each remaining attempt with its own capture instant")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := capture.Captured(cancelled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled read returned captured content")
	}
	//glippy:ignore nil-context -- this test proves a nil context returns no captured content.
	if got, err := capture.Captured(nil); !errors.Is(err, ErrInvalidInput) || got != nil {
		t.Fatal("nil context returned captured content")
	}
	if err := capture.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := capture.Captured(t.Context()); !errors.Is(err, ErrUnavailable) || got != nil {
		t.Fatal("closed capture exposed former payloads")
	}
	var zero *CaptureSender
	if got, err := zero.Captured(t.Context()); !errors.Is(err, ErrInvalidInput) || got != nil {
		t.Fatal("nil capture returned content")
	}
}

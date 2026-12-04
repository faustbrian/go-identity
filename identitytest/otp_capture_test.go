package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestOTPMailCaptureGetReportsExactCurrentCodeOrAbsence(t *testing.T) {
	directory := privateVerificationMailbox(t)
	want := otpRequest("person@example.invalid")
	writeVerificationMail(t, directory, "other.json", "Person@example.invalid", "111111", time.Now().Add(time.Minute))
	writeVerificationMail(t, directory, "expired.json", want.Recipient, "222222", time.Now().Add(-time.Minute))
	writeMailProfile(t, directory, "link.json", want.Recipient, "", verificationEndpoint+"?token=fixture-link", time.Now().Add(time.Minute))
	capture := newVerificationCapture(t, directory)
	ctx := t.Context()
	if out, found, err := capture.GetOTP(ctx, want); err != nil || found || out != (identitytest.CapturedOTP{}) {
		t.Fatal("unrelated and expired mail must report explicit absence")
	}
	writeVerificationMail(t, directory, "code.json", want.Recipient, "001234", time.Now().Add(time.Minute))
	out, found, err := capture.GetOTP(ctx, want)
	if code, codeErr := out.Code(); err != nil || !found || codeErr != nil || code != "001234" {
		t.Fatal("lookup did not return the original exact-recipient code")
	}
	writeVerificationMail(t, directory, "another.json", want.Recipient, "333333", time.Now().Add(time.Minute))
	var conflict identity.ConflictError
	if out, found, err := capture.GetOTP(ctx, want); !errors.As(err, &conflict) || found || out != (identitytest.CapturedOTP{}) {
		t.Fatal("multiple live deliveries must report a conflict, not a code")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if out, found, err := capture.GetOTP(cancelled, want); !errors.Is(err, context.Canceled) || found || out != (identitytest.CapturedOTP{}) {
		t.Fatal("cancelled lookup must not disclose a code")
	}
}

func TestOTPMailCaptureReturnsCurrentExactRecipientCodeWithLeadingZeroes(t *testing.T) {
	directory := privateVerificationMailbox(t)
	writeVerificationMail(t, directory, "wrong-recipient.json", "other@example.invalid", "malformed", time.Now().Add(time.Minute))
	writeVerificationMail(t, directory, "expired.json", "person@example.invalid", "123456", time.Now().Add(-time.Minute))
	writeVerificationMail(t, directory, "current.json", "person@example.invalid", "001234", time.Now().Add(time.Minute))
	capture := newVerificationCapture(t, directory)
	result, err := capture.WaitOTP(context.Background(), otpRequest("person@example.invalid"))
	if code, codeErr := result.Code(); err != nil || codeErr != nil || code != "001234" {
		t.Fatal("capture did not preserve the current exact-recipient code")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 3 {
		t.Fatal("code capture changed caller-owned mail")
	}
}

func TestMailCaptureKeepsCoexistingVerificationAndOTPCredentialsDistinct(t *testing.T) {
	directory := privateVerificationMailbox(t)
	writeVerificationMail(t, directory, "code.json", "person@example.invalid", "001234", time.Now().Add(time.Minute))
	writeMailProfile(t, directory, "link.json", "person@example.invalid", "", verificationEndpoint+"?token=link-credential", time.Now().Add(time.Minute))
	capture := newVerificationCapture(t, directory)
	verification, err := capture.Wait(context.Background(), verificationRequest("person@example.invalid"))
	if token, tokenErr := verification.Token(); err != nil || tokenErr != nil || token != "link-credential" {
		t.Fatal("recognized code mail prevented link capture")
	}
	code, err := capture.WaitOTP(context.Background(), otpRequest("person@example.invalid"))
	if value, codeErr := code.Code(); err != nil || codeErr != nil || value != "001234" {
		t.Fatal("recognized verification link prevented code capture")
	}
}

func TestOTPMailCaptureRejectsAmbiguousAndMalformedCurrentMail(t *testing.T) {
	for name, fixture := range map[string]struct{ subject, body string }{
		"short":               {"Verification", "12345"},
		"long":                {"Verification", "1234567"},
		"whitespace":          {"Verification", " 123456"},
		"newline":             {"Verification", "123456\n"},
		"unicode digits":      {"Verification", "１２３４５６"},
		"letters":             {"Verification", "12345a"},
		"wrong subject":       {"Other", "123456"},
		"empty subject":       {"", "123456"},
		"empty body":          {"Verification", ""},
		"wrong link endpoint": {"", "https://foreign.invalid/email/confirm?token=private-token"},
		"malformed link":      {"", verificationEndpoint + "?token=private-token&token=other"},
		"wrong link subject":  {"Other", verificationEndpoint + "?token=private-token"},
	} {
		t.Run(name, func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			writeVerificationMail(t, directory, "current.json", "person@example.invalid", "001234", time.Now().Add(time.Minute))
			writeMailProfile(t, directory, "malformed.json", "person@example.invalid", fixture.subject, fixture.body, time.Now().Add(time.Minute))
			result, err := newVerificationCapture(t, directory).WaitOTP(context.Background(), otpRequest("person@example.invalid"))
			assertNoCapturedCode(t, result, err)
			var conflict identity.ConflictError
			if !errors.As(err, &conflict) || strings.Contains(fmt.Sprint(err), "private-token") || strings.Contains(fmt.Sprint(err), "person@example.invalid") || strings.Contains(fmt.Sprint(err), "001234") {
				t.Fatal("malformed expected mail did not fail closed with a safe error")
			}
		})
	}
	for _, second := range []string{"001234", "987654"} {
		t.Run("multiple code deliveries", func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			writeVerificationMail(t, directory, "first.json", "person@example.invalid", "001234", time.Now().Add(time.Minute))
			writeVerificationMail(t, directory, "second.json", "person@example.invalid", second, time.Now().Add(time.Minute))
			result, err := newVerificationCapture(t, directory).WaitOTP(context.Background(), otpRequest("person@example.invalid"))
			assertNoCapturedCode(t, result, err)
		})
	}
}

func TestOTPMailCaptureDoesNotReceiveExpiredOrOtherRecipientMail(t *testing.T) {
	directory := privateVerificationMailbox(t)
	writeVerificationMail(t, directory, "expired.json", "person@example.invalid", "001234", time.Now().Add(-time.Minute))
	writeVerificationMail(t, directory, "other.json", "Person@example.invalid", "001234", time.Now().Add(time.Minute))
	writeMailProfile(t, directory, "link.json", "person@example.invalid", "", verificationEndpoint+"?token=current-link", time.Now().Add(time.Minute))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	result, err := newVerificationCapture(t, directory).WaitOTP(ctx, otpRequest("person@example.invalid"))
	assertNoCapturedCode(t, result, err)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("zero current code candidates did not retain the caller deadline")
	}
}

func TestOTPMailCaptureRejectsMissingInputsAndHonorsCancellation(t *testing.T) {
	capture := newVerificationCapture(t, privateVerificationMailbox(t))
	var zero identitytest.VerificationMailCapture
	for _, test := range []struct {
		capture identitytest.VerificationMailCapture
		ctx     context.Context
		request identitytest.OTPMailRequest
	}{
		{zero, context.Background(), otpRequest("person@example.invalid")},
		{capture, nil, otpRequest("person@example.invalid")},
		{capture, context.Background(), otpRequest("")},
		{capture, context.Background(), identitytest.OTPMailRequest{Recipient: "person@example.invalid"}},
		{capture, context.Background(), identitytest.OTPMailRequest{Recipient: "person@example.invalid", VerificationCallbackURL: "http://example.invalid/email/confirm"}},
	} {
		result, err := test.capture.WaitOTP(test.ctx, test.request)
		assertNoCapturedCode(t, result, err)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) {
			t.Fatal("invalid code-capture input did not fail before polling")
		}
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("private cancellation credential"))
	result, err := capture.WaitOTP(ctx, otpRequest("person@example.invalid"))
	assertNoCapturedCode(t, result, err)
	if !errors.Is(err, context.Canceled) || strings.Contains(fmt.Sprint(err), "private cancellation credential") {
		t.Fatal("code capture lost cancellation identity or disclosed its cause")
	}
}

func TestOTPMailCaptureCleanupInvalidatesWaitsCodesAndFormattingIsRedacted(t *testing.T) {
	directory := privateVerificationMailbox(t)
	writeVerificationMail(t, directory, "message.json", "person@example.invalid", "001234", time.Now().Add(time.Minute))
	var capture identitytest.VerificationMailCapture
	var result identitytest.CapturedOTP
	request := otpRequest("person@example.invalid")
	t.Run("owner", func(t *testing.T) {
		capture = newVerificationCapture(t, directory)
		var err error
		result, err = capture.WaitOTP(context.Background(), request)
		if err != nil {
			t.Fatal("capture before cleanup", err)
		}
		for _, value := range []any{capture, &capture, result, &result, request, &request} {
			for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
				printed := fmt.Sprintf(format, value)
				if !strings.Contains(printed, "[REDACTED]") || strings.Contains(printed, "001234") || strings.Contains(printed, "person@example.invalid") || strings.Contains(printed, directory) {
					t.Fatal("code capture formatting disclosed private fixture data")
				}
			}
		}
	})
	if code, err := result.Code(); err == nil || code != "" {
		t.Fatal("cleanup retained code access")
	}
	result, err := capture.WaitOTP(context.Background(), request)
	assertNoCapturedCode(t, result, err)
	completed := make(chan error, 1)
	t.Run("waiting owner", func(t *testing.T) {
		capture := newVerificationCapture(t, privateVerificationMailbox(t))
		go func() {
			_, err := capture.WaitOTP(context.Background(), request)
			completed <- err
		}()
	})
	select {
	case err := <-completed:
		if err == nil {
			t.Fatal("cleaned up code wait succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("code wait outlived owner cleanup")
	}
}

func TestOTPMailCapturePreservesOriginalCodeExpiry(t *testing.T) {
	directory := privateVerificationMailbox(t)
	until := time.Now().Add(150 * time.Millisecond)
	writeVerificationMail(t, directory, "message.json", "person@example.invalid", "001234", until)
	result, err := newVerificationCapture(t, directory).WaitOTP(context.Background(), otpRequest("person@example.invalid"))
	if err != nil {
		t.Fatal("capture finite code", err)
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	<-timer.C
	if code, err := result.Code(); err == nil || code != "" {
		t.Fatal("capture renewed the delivered validity")
	}
}

func TestOTPMailCaptureConcurrentRecipientsDoNotMix(t *testing.T) {
	directory := privateVerificationMailbox(t)
	capture := newVerificationCapture(t, directory)
	for i := 0; i < 8; i++ {
		writeVerificationMail(t, directory, fmt.Sprintf("%d.json", i), fmt.Sprintf("person-%d@example.invalid", i), fmt.Sprintf("%06d", i), time.Now().Add(time.Minute))
	}
	for i := 0; i < 8; i++ {
		t.Run(fmt.Sprintf("recipient-%d", i), func(t *testing.T) {
			t.Parallel()
			result, err := capture.WaitOTP(context.Background(), otpRequest(fmt.Sprintf("person-%d@example.invalid", i)))
			if code, codeErr := result.Code(); err != nil || codeErr != nil || code != fmt.Sprintf("%06d", i) {
				t.Fatal("concurrent recipient capture mixed code credentials")
			}
		})
	}
}

func TestOTPMailCaptureWaitsForAtomicPublication(t *testing.T) {
	directory := privateVerificationMailbox(t)
	capture := newVerificationCapture(t, directory)
	wire, err := json.Marshal(map[string]any{"recipient": "person@example.invalid", "subject": "Verification", "body": "001234", "validUntil": time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal("encode pending code mail", err)
	}
	pending := filepath.Join(directory, ".pending")
	if os.WriteFile(pending, wire, 0600) != nil {
		t.Fatal("write pending code mail")
	}
	completed := make(chan error, 1)
	go func() {
		completed <- os.Rename(pending, filepath.Join(directory, "code.json"))
	}()
	result, err := capture.WaitOTP(context.Background(), otpRequest("person@example.invalid"))
	if publishErr := <-completed; publishErr != nil {
		t.Fatal("publish code mail", publishErr)
	}
	if code, codeErr := result.Code(); err != nil || codeErr != nil || code != "001234" {
		t.Fatal("capture missed atomically published code")
	}
}

func TestOTPMailCaptureRejectsMalformedFilesystemMail(t *testing.T) {
	for _, kind := range []string{"world-readable", "symlink", "oversized", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			name := filepath.Join(directory, "message.json")
			switch kind {
			case "world-readable":
				writeVerificationMail(t, directory, "message.json", "person@example.invalid", "001234", time.Now().Add(time.Minute))
				if err := os.Chmod(name, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				target := filepath.Join(t.TempDir(), "outside")
				if os.WriteFile(target, []byte("private mail"), 0600) != nil {
					t.Fatal("write symlink target")
				}
				if err := os.Symlink(target, name); err != nil {
					t.Fatal(err)
				}
			default:
				wire := "{malformed private mail"
				if kind == "oversized" {
					wire = strings.Repeat("x", 8193)
				}
				if os.WriteFile(name, []byte(wire), 0600) != nil {
					t.Fatal("write invalid code mail")
				}
			}
			result, err := newVerificationCapture(t, directory).WaitOTP(context.Background(), otpRequest("person@example.invalid"))
			assertNoCapturedCode(t, result, err)
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) {
				t.Fatal("unsafe mailbox was not rejected")
			}
		})
	}
}

func TestOTPMailCaptureHasDefaultBoundedWait(t *testing.T) {
	capture := newVerificationCapture(t, privateVerificationMailbox(t))
	started := time.Now()
	result, err := capture.WaitOTP(context.Background(), otpRequest("missing@example.invalid"))
	assertNoCapturedCode(t, result, err)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 7*time.Second {
		t.Fatal("code capture did not enforce its five-second wait budget")
	}
}

func FuzzOTPMailCapture(f *testing.F) {
	for _, seed := range []struct{ subject, body string }{{"Verification", "001234"}, {"Verification", "12345"}, {"Verification", "１２３４５６"}, {"", verificationEndpoint + "?token=synthetic"}, {"Other", "001234"}} {
		f.Add(seed.subject, seed.body)
	}
	f.Fuzz(func(t *testing.T, subject, body string) {
		if len(subject)+len(body) > 4096 {
			return
		}
		directory := privateVerificationMailbox(t)
		writeMailProfile(t, directory, "message.json", "person@example.invalid", subject, body, time.Now().Add(time.Minute))
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		result, err := newVerificationCapture(t, directory).WaitOTP(ctx, otpRequest("person@example.invalid"))
		if err != nil {
			assertNoCapturedCode(t, result, err)
			return
		}
		code, codeErr := result.Code()
		if codeErr != nil || subject != "Verification" || len(body) != 6 || code != body {
			t.Fatal("capture accepted a different mail profile")
		}
		for i := range len(body) {
			if body[i] < '0' || body[i] > '9' {
				t.Fatal("capture accepted a non-ASCII code")
			}
		}
	})
}

func otpRequest(recipient string) identitytest.OTPMailRequest {
	return identitytest.OTPMailRequest{Recipient: recipient, VerificationCallbackURL: verificationEndpoint}
}

func assertNoCapturedCode(t testing.TB, result identitytest.CapturedOTP, err error) {
	t.Helper()
	if code, codeErr := result.Code(); err == nil || codeErr == nil || code != "" {
		t.Fatal("rejected capture returned a code")
	}
}

func writeMailProfile(t testing.TB, directory, name, recipient, subject, body string, until time.Time) {
	t.Helper()
	wire, err := json.Marshal(map[string]any{"recipient": recipient, "subject": subject, "body": body, "validUntil": until})
	if err != nil {
		t.Fatal("encode synthetic captured mail", err)
	}
	if os.WriteFile(filepath.Join(directory, name), wire, 0600) != nil {
		t.Fatal("write synthetic captured mail")
	}
}

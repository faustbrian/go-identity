package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const verificationEndpoint = "https://127.0.0.1:8443/email/confirm"

func TestVerificationMailCaptureReturnsOnlyExactRecipientCurrentCandidate(t *testing.T) {
	directory := privateVerificationMailbox(t)
	writeVerificationMail(t, directory, "wrong-recipient.json", "other@example.invalid", "not a verification link", time.Now().Add(time.Minute))
	writeVerificationMail(t, directory, "expired.json", "person@example.invalid", "expired content is ignored", time.Now().Add(-time.Minute))
	writeVerificationMail(t, directory, "current.json", "person@example.invalid", verificationEndpoint+"?token=current-candidate", time.Now().Add(time.Minute))
	mail := newVerificationCapture(t, directory)
	result, err := mail.Wait(context.Background(), verificationRequest("person@example.invalid"))
	if err != nil {
		t.Fatal("capture current verification", err)
	}
	if token, err := result.Token(); err != nil || token != "current-candidate" {
		t.Fatal("capture returned a different verification credential")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 3 {
		t.Fatal("reading captured mail changed the caller-owned mailbox")
	}
}

func TestVerificationMailCaptureRejectsAmbiguousCurrentCandidates(t *testing.T) {
	directory := privateVerificationMailbox(t)
	writeVerificationMail(t, directory, "first.json", "person@example.invalid", "https://127.0.0.1:8443/email/confirm?token=first-candidate", time.Now().Add(time.Minute))
	writeVerificationMail(t, directory, "second.json", "person@example.invalid", "https://127.0.0.1:8443/email/confirm?token=second-candidate", time.Now().Add(time.Minute))
	mail, err := identitytest.NewVerificationMailCapture(t, directory)
	if err != nil {
		t.Fatal("open synthetic mailbox", err)
	}
	verification, err := mail.Wait(context.Background(), identitytest.VerificationMailRequest{Recipient: "person@example.invalid", CallbackURL: "https://127.0.0.1:8443/email/confirm"})
	if token, tokenErr := verification.Token(); err == nil || tokenErr == nil || token != "" {
		t.Fatal("ambiguous current verification deliveries must return no credential")
	}
}

func TestVerificationMailCaptureDoesNotIgnoreMalformedCodeMail(t *testing.T) {
	for name, fixture := range map[string]struct{ subject, body string }{
		"wrong subject":  {"Other", "001234"},
		"short code":     {"Verification", "01234"},
		"long code":      {"Verification", "0012345"},
		"non-ASCII code": {"Verification", "１２３４５６"},
		"padded code":    {"Verification", "001234\n"},
	} {
		t.Run(name, func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			writeVerificationMail(t, directory, "link.json", "person@example.invalid", verificationEndpoint+"?token=current", time.Now().Add(time.Minute))
			writeMailProfile(t, directory, "bad-code.json", "person@example.invalid", fixture.subject, fixture.body, time.Now().Add(time.Minute))
			result, err := newVerificationCapture(t, directory).Wait(context.Background(), verificationRequest("person@example.invalid"))
			assertNoCapturedCredential(t, result, err)
		})
	}
}

func TestVerificationMailCaptureRejectsUnpermittedLinks(t *testing.T) {
	for name, body := range map[string]string{
		"scheme":             "http://127.0.0.1:8443/email/confirm?token=credential",
		"host":               "https://foreign.invalid:8443/email/confirm?token=credential",
		"port":               "https://127.0.0.1:8444/email/confirm?token=credential",
		"path":               "https://127.0.0.1:8443/password/reset?token=credential",
		"escaped path":       "https://127.0.0.1:8443/%65mail/confirm?token=credential",
		"userinfo":           "https://secret@127.0.0.1:8443/email/confirm?token=credential",
		"fragment":           verificationEndpoint + "?token=credential#hidden",
		"empty fragment":     verificationEndpoint + "?token=credential#",
		"duplicate":          verificationEndpoint + "?token=first&token=second",
		"missing":            verificationEndpoint,
		"empty":              verificationEndpoint + "?token=",
		"extra query":        verificationEndpoint + "?token=credential&redirect=foreign",
		"bad query":          verificationEndpoint + "?token=%ff;other=credential",
		"noncanonical query": verificationEndpoint + "?%74oken=credential",
		"oversized":          verificationEndpoint + "?token=" + strings.Repeat("x", 4096),
	} {
		t.Run(name, func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			writeVerificationMail(t, directory, "message.json", "person@example.invalid", body, time.Now().Add(time.Minute))
			result, err := newVerificationCapture(t, directory).Wait(context.Background(), verificationRequest("person@example.invalid"))
			assertNoCapturedCredential(t, result, err)
			if strings.Contains(fmt.Sprint(err), body) || strings.Contains(fmt.Sprint(err), "credential") {
				t.Fatal("capture failure disclosed message content")
			}
		})
	}
}

func TestVerificationMailCaptureRejectsNoncanonicalCallback(t *testing.T) {
	mail := newVerificationCapture(t, privateVerificationMailbox(t))
	for _, callback := range []string{
		"", "http://example.invalid/email/confirm", "https://EXAMPLE.invalid/email/confirm",
		"https://example.invalid./email/confirm", "https://example.invalid:/email/confirm",
		"https://example.invalid:08443/email/confirm", "https://example.invalid:65536/email/confirm",
		"https://user@example.invalid/email/confirm", "https://example.invalid/email/../confirm",
		"https://example.invalid/%65mail/confirm", verificationEndpoint + "?token=secret", verificationEndpoint + "?", verificationEndpoint + "#",
	} {
		result, err := mail.Wait(context.Background(), identitytest.VerificationMailRequest{Recipient: "person@example.invalid", CallbackURL: callback})
		assertNoCapturedCredential(t, result, err)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) {
			t.Fatal("noncanonical callback must be rejected before polling")
		}
	}
}

func TestVerificationMailCaptureRejectsMissingInputs(t *testing.T) {
	mail := newVerificationCapture(t, privateVerificationMailbox(t))
	var zero identitytest.VerificationMailCapture
	result, err := zero.Wait(context.Background(), verificationRequest("person@example.invalid"))
	assertNoCapturedCredential(t, result, err)
	result, err = mail.Wait(nil, verificationRequest("person@example.invalid"))
	assertNoCapturedCredential(t, result, err)
	result, err = mail.Wait(context.Background(), verificationRequest(""))
	assertNoCapturedCredential(t, result, err)
	var absentOwner *testing.T
	if _, err := identitytest.NewVerificationMailCapture(absentOwner, privateVerificationMailbox(t)); err == nil {
		t.Fatal("typed-nil lifecycle owner was adopted")
	}
}

func TestVerificationMailCaptureRejectsUnsafeFilesystemAndMalformedMessages(t *testing.T) {
	for _, kind := range []string{"world-readable", "symlink", "directory", "empty", "oversized", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			name := filepath.Join(directory, "message.json")
			switch kind {
			case "world-readable":
				writeVerificationMail(t, directory, "message.json", "person@example.invalid", verificationEndpoint+"?token=private", time.Now().Add(time.Minute))
				if err := os.Chmod(name, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				target := filepath.Join(t.TempDir(), "outside.json")
				if err := os.WriteFile(target, []byte("outside content"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, name); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(name, 0700); err != nil {
					t.Fatal(err)
				}
			default:
				data := ""
				if kind == "oversized" {
					data = strings.Repeat("x", 8193)
				}
				if kind == "malformed" {
					data = "{invalid message secret"
				}
				if err := os.WriteFile(name, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			result, err := newVerificationCapture(t, directory).Wait(context.Background(), verificationRequest("person@example.invalid"))
			assertNoCapturedCredential(t, result, err)
		})
	}
}

func TestVerificationMailCaptureBoundsDirectoryEntries(t *testing.T) {
	directory := privateVerificationMailbox(t)
	for i := 0; i < 1025; i++ {
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("pending-%04d", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := newVerificationCapture(t, directory).Wait(context.Background(), verificationRequest("person@example.invalid"))
	assertNoCapturedCredential(t, result, err)
}

func TestVerificationMailCaptureRejectsNonprivateAndSymlinkDirectories(t *testing.T) {
	directory := privateVerificationMailbox(t)
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := identitytest.NewVerificationMailCapture(t, directory); err == nil {
		t.Fatal("nonprivate mailbox was adopted")
	}
	link := filepath.Join(t.TempDir(), "mailbox")
	if err := os.Symlink(privateVerificationMailbox(t), link); err != nil {
		t.Fatal(err)
	}
	if _, err := identitytest.NewVerificationMailCapture(t, link); err == nil {
		t.Fatal("symlink mailbox was adopted")
	}
	if _, err := identitytest.NewVerificationMailCapture(nil, directory); err == nil {
		t.Fatal("capture without a lifecycle owner was adopted")
	}
}

func TestVerificationMailCaptureWaitsForPublishedDeliveryAndHonorsCancellation(t *testing.T) {
	directory := privateVerificationMailbox(t)
	mail := newVerificationCapture(t, directory)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := mail.Wait(ctx, verificationRequest("person@example.invalid"))
	assertNoCapturedCredential(t, result, err)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("capture lost cancellation identity")
	}

	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	result, err = mail.Wait(ctx, verificationRequest("person@example.invalid"))
	assertNoCapturedCredential(t, result, err)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("capture lost caller deadline identity")
	}

	published := make(chan struct{})
	go func() {
		defer close(published)
		// Match localMailbox's atomic publication of a complete private file.
		wire, encodeErr := json.Marshal(map[string]any{"recipient": "person@example.invalid", "body": verificationEndpoint + "?token=published", "validUntil": time.Now().Add(time.Minute)})
		if encodeErr != nil {
			return
		}
		pending := filepath.Join(directory, ".pending")
		if os.WriteFile(pending, wire, 0600) != nil {
			return
		}
		_ = os.Rename(pending, filepath.Join(directory, "published.json"))
	}()
	result, err = mail.Wait(context.Background(), verificationRequest("person@example.invalid"))
	<-published
	if token, tokenErr := result.Token(); err != nil || tokenErr != nil || token != "published" {
		t.Fatal("wait did not observe the actual published delivery")
	}
}

func TestVerificationMailCaptureHasDefaultBoundedWait(t *testing.T) {
	mail := newVerificationCapture(t, privateVerificationMailbox(t))
	start := time.Now()
	result, err := mail.Wait(context.Background(), verificationRequest("missing@example.invalid"))
	assertNoCapturedCredential(t, result, err)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 7*time.Second {
		t.Fatal("capture did not enforce its five-second wait budget")
	}
}

func TestVerificationMailCaptureParallelRecipientsDoNotMix(t *testing.T) {
	directory := privateVerificationMailbox(t)
	mail := newVerificationCapture(t, directory)
	for i := 0; i < 8; i++ {
		recipient := fmt.Sprintf("person-%d@example.invalid", i)
		token := fmt.Sprintf("candidate-%d", i)
		writeVerificationMail(t, directory, fmt.Sprintf("%d.json", i), recipient, verificationEndpoint+"?token="+token, time.Now().Add(time.Minute))
	}
	for i := 0; i < 8; i++ {
		t.Run(fmt.Sprintf("recipient-%d", i), func(t *testing.T) {
			t.Parallel()
			result, err := mail.Wait(context.Background(), verificationRequest(fmt.Sprintf("person-%d@example.invalid", i)))
			if token, tokenErr := result.Token(); err != nil || tokenErr != nil || token != fmt.Sprintf("candidate-%d", i) {
				t.Fatal("parallel recipient capture mixed credentials")
			}
		})
	}
}

func TestVerificationMailCaptureCleanupInvalidatesWaitsAndCapturedTokens(t *testing.T) {
	var capture identitytest.VerificationMailCapture
	var captured identitytest.CapturedVerification
	directory := privateVerificationMailbox(t)
	writeVerificationMail(t, directory, "message.json", "person@example.invalid", verificationEndpoint+"?token=private-candidate", time.Now().Add(time.Minute))
	t.Run("owner", func(t *testing.T) {
		capture = newVerificationCapture(t, directory)
		var err error
		captured, err = capture.Wait(context.Background(), verificationRequest("person@example.invalid"))
		if err != nil {
			t.Fatal("capture before cleanup", err)
		}
		request := verificationRequest("person@example.invalid")
		for _, value := range []any{capture, &capture, captured, &captured, request, &request} {
			for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
				printed := fmt.Sprintf(format, value)
				if !strings.Contains(printed, "[REDACTED]") || strings.Contains(printed, "private-candidate") || strings.Contains(printed, "person@example.invalid") || strings.Contains(printed, directory) {
					t.Fatal("capture formatting disclosed fixture information")
				}
			}
		}
	})
	if token, err := captured.Token(); err == nil || token != "" {
		t.Fatal("cleanup retained credential access")
	}
	result, err := capture.Wait(context.Background(), verificationRequest("person@example.invalid"))
	assertNoCapturedCredential(t, result, err)
	if _, err := os.Stat(filepath.Join(directory, "message.json")); err != nil {
		t.Fatal("cleanup removed caller-owned mail")
	}

	completed := make(chan error, 1)
	t.Run("waiting owner", func(t *testing.T) {
		mail := newVerificationCapture(t, privateVerificationMailbox(t))
		go func() {
			_, err := mail.Wait(context.Background(), verificationRequest("missing@example.invalid"))
			completed <- err
		}()
	})
	select {
	case err := <-completed:
		if err == nil {
			t.Fatal("closed capture wait succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("capture wait outlived owner cleanup")
	}
}

func TestVerificationMailCaptureTokenExpiresWithoutRenewal(t *testing.T) {
	directory := privateVerificationMailbox(t)
	until := time.Now().Add(150 * time.Millisecond)
	writeVerificationMail(t, directory, "message.json", "person@example.invalid", verificationEndpoint+"?token=short-lived", until)
	result, err := newVerificationCapture(t, directory).Wait(context.Background(), verificationRequest("person@example.invalid"))
	if err != nil {
		t.Fatal("capture short-lived delivery", err)
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	<-timer.C
	if token, err := result.Token(); err == nil || token != "" {
		t.Fatal("captured token validity was extended")
	}
}

func FuzzVerificationMailCapture(f *testing.F) {
	for _, body := range []string{verificationEndpoint + "?token=synthetic", verificationEndpoint + "?token=one&token=two", verificationEndpoint + "?token=%", "https://foreign.invalid/email/confirm?token=synthetic", ""} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 8193 {
			return
		}
		directory := privateVerificationMailbox(t)
		writeVerificationMail(t, directory, "message.json", "person@example.invalid", body, time.Now().Add(time.Minute))
		result, err := newVerificationCapture(t, directory).Wait(context.Background(), verificationRequest("person@example.invalid"))
		if err != nil {
			assertNoCapturedCredential(t, result, err)
			return
		}
		token, err := result.Token()
		if err != nil || token == "" || len(body) > 4096 || body != verificationEndpoint+"?token="+url.QueryEscape(token) {
			t.Fatal("capture accepted a noncanonical or unpermitted credential link")
		}
	})
}

func newVerificationCapture(t testing.TB, directory string) identitytest.VerificationMailCapture {
	t.Helper()
	capture, err := identitytest.NewVerificationMailCapture(t, directory)
	if err != nil {
		t.Fatal("adopt private fixture mailbox", err)
	}
	return capture
}

func privateVerificationMailbox(t testing.TB) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal("make synthetic mailbox private", err)
	}
	return directory
}

func verificationRequest(recipient string) identitytest.VerificationMailRequest {
	return identitytest.VerificationMailRequest{Recipient: recipient, CallbackURL: verificationEndpoint}
}

func assertNoCapturedCredential(t testing.TB, result identitytest.CapturedVerification, err error) {
	t.Helper()
	if token, tokenErr := result.Token(); err == nil || tokenErr == nil || token != "" {
		t.Fatal("rejected capture returned a credential")
	}
}

func writeVerificationMail(t testing.TB, directory, name, recipient, body string, until time.Time) {
	t.Helper()
	data, err := json.Marshal(struct {
		Recipient  string    `json:"recipient"`
		Subject    string    `json:"subject"`
		Body       string    `json:"body"`
		ValidUntil time.Time `json:"validUntil"`
	}{recipient, "Verification", body, until})
	if err != nil {
		t.Fatal("encode synthetic captured delivery", err)
	}
	if err := os.WriteFile(filepath.Join(directory, name), data, 0600); err != nil {
		t.Fatal("write synthetic captured delivery", err)
	}
}

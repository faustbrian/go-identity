package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
)

// OTPMailRequest selects a byte-exact recipient in the Reference baseline's
// sign-in code profile. VerificationCallbackURL is the canonical HTTPS
// registration verification endpoint, without query or fragment; it identifies
// coexisting verification-link mail, not an OTP callback or post-signin redirect.
type OTPMailRequest struct {
	Recipient               string
	VerificationCallbackURL string
}

// CapturedOTP retains one captured code, its registered purpose and original
// delivered expiry. Copies share the originating capture's test cleanup
// lifetime. Only Code exposes the credential; all diagnostic formatting is
// redacted. The zero value means no OTP was captured.
type CapturedOTP struct {
	done       <-chan struct{}
	code       string
	purpose    delivery.MessagePurpose
	validUntil time.Time
}

// Code returns the captured credential only before its delivered expiry and
// test cleanup. The caller owns custody of the returned string and submits it
// through the normal public sign-in endpoint. Capture does not establish server
// acceptance, challenge identity, purpose binding or one-time consumption.
func (v CapturedOTP) Code() (string, error) {
	if v.done == nil || v.code == "" {
		return "", identity.InvalidInputError{Field: "otp"}
	}
	select {
	case <-v.done:
		return "", identity.ConflictError{}
	default:
	}
	if !v.validUntil.After(time.Now()) {
		return "", identity.ConflictError{}
	}
	return v.code, nil
}

// Purpose returns the registered delivery purpose, or empty for mailbox
// captures, which carry no purpose metadata.
func (v CapturedOTP) Purpose() delivery.MessagePurpose { return v.purpose }

// ExpiresAt returns the delivered UTC expiry; zero means no OTP was captured.
func (v CapturedOTP) ExpiresAt() time.Time { return v.validUntil }

// Format redacts recipient and callback data for every formatting verb.
func (OTPMailRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OTPMailRequest([REDACTED])")
}

// Format redacts captured credentials for every formatting verb.
func (CapturedOTP) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.CapturedOTP([REDACTED])")
}

// GetOTP scans the private test mailbox once using WaitOTP's exact recipient,
// mail profile and expiry rules. No current code returns a zero value, false
// and nil. Ambiguous or malformed matching mail, cancellation and closed
// capture return errors, not absence. The lookup never polls or changes mail.
func (c VerificationMailCapture) GetOTP(ctx context.Context, req OTPMailRequest) (CapturedOTP, bool, error) {
	callback, err := c.otpQuery(ctx, req)
	if err != nil {
		return CapturedOTP{}, false, err
	}
	code, err := c.state.currentOTP(ctx, req.Recipient, callback)
	return code, code.done != nil, err
}

// WaitOTP reads the existing private Reference mailbox for at most five seconds
// or the earlier caller deadline. Only subject "Verification" and a body of
// exactly six ASCII digits match the native baseline sign-in code profile;
// leading zeroes are preserved. Recognized registration-link mail is ignored.
// Wrong-recipient and expired mail is ignored; malformed mail and multiple live
// code candidates fail closed. No files or server state are changed. Cleanup
// invalidates waits and results; cancellation preserves errors.Is identity
// without disclosing caller-controlled causes.
func (c VerificationMailCapture) WaitOTP(ctx context.Context, req OTPMailRequest) (CapturedOTP, error) {
	callback, err := c.otpQuery(ctx, req)
	if err != nil {
		return CapturedOTP{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, maximumVerificationWait)
	defer cancel()
	ticker := time.NewTicker(verificationPollInterval)
	defer ticker.Stop()
	for {
		candidate, err := c.state.currentOTP(bounded, req.Recipient, callback)
		if err != nil {
			return CapturedOTP{}, err
		}
		if candidate.code != "" {
			return candidate, nil
		}
		select {
		case <-bounded.Done():
			return CapturedOTP{}, bounded.Err()
		case <-c.state.done:
			return CapturedOTP{}, identity.ConflictError{}
		case <-ticker.C:
		}
	}
}

func (c VerificationMailCapture) otpQuery(ctx context.Context, req OTPMailRequest) (*url.URL, error) {
	if !testing.Testing() || ctx == nil || c.state == nil {
		return nil, identity.InvalidInputError{Field: "capture"}
	}
	callback, err := canonicalVerificationCallback(req.VerificationCallbackURL)
	if err != nil || req.Recipient == "" || len(req.Recipient) > maximumCapturedMailBytes {
		return nil, identity.InvalidInputError{Field: "otp"}
	}
	return callback, nil
}

func (s *verificationMailState) currentOTP(ctx context.Context, recipient string, callback *url.URL) (CapturedOTP, error) {
	if err := s.check(ctx); err != nil {
		return CapturedOTP{}, err
	}
	candidate, err := s.scanOTP(ctx, recipient, callback)
	if err != nil {
		return CapturedOTP{}, err
	}
	if err := s.check(ctx); err != nil {
		return CapturedOTP{}, err
	}
	if candidate.done != nil {
		if _, err := candidate.Code(); err != nil {
			return CapturedOTP{}, err
		}
	}
	return candidate, nil
}

func (s *verificationMailState) scanOTP(ctx context.Context, recipient string, callback *url.URL) (CapturedOTP, error) {
	var candidate CapturedOTP
	err := s.scanMessages(ctx, recipient, func(message capturedMailMessage) error {
		// graph.go's registration template has no subject and contains only
		// its canonical verification URL. Other mail must not be silently skipped.
		if message.Subject == "" {
			if _, err := verificationToken(message.Body, callback); err == nil {
				return nil
			}
		}
		if !baselineSigninCode(message) || candidate.code != "" {
			return identity.ConflictError{}
		}
		candidate = CapturedOTP{done: s.done, code: message.Body, validUntil: message.ValidUntil.UTC()}
		return nil
	})
	if err != nil {
		return CapturedOTP{}, err
	}
	return candidate, nil
}

func baselineSigninCode(message capturedMailMessage) bool {
	// reference/cmd/identity-baseline/graph.go pins the native PurposeSignin
	// profile to six decimal digits and the otp-code template to this subject.
	// The mailbox has no purpose/command metadata; do not infer either here.
	if message.Subject != "Verification" || len(message.Body) != 6 {
		return false
	}
	for i := range len(message.Body) {
		if message.Body[i] < '0' || message.Body[i] > '9' {
			return false
		}
	}
	return true
}

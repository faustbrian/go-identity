package identitytest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
)

// Result bounds from the v1 identitytest contract.
const (
	maxCapturedIdentifier = 512
	maxCapturedOTP        = 128
	maxCapturedBody       = 64 << 10
)

// IdentitytestOtpGetRequest selects one OTP captured by the receiving
// OTPCapture. Identifier is the byte-exact canonical recipient. An empty
// Purpose matches any registered native OTP purpose; a non-empty one must be
// one of them. The receiver is the isolated instance: no other capture is read.
type IdentitytestOtpGetRequest struct {
	Identifier string
	Purpose    delivery.MessagePurpose
}

// IdentitytestOtpGetResult reports Found false with a zero OTP when nothing
// matches; Found true carries exactly one captured OTP.
type IdentitytestOtpGetResult struct {
	OTP   CapturedOTP
	Found bool
}

// IdentitytestOtpGet returns the single matching OTP from this capture. The
// code is the captured message body, which the composed template must render
// as the bare code (1..128 printable non-space ASCII bytes), as the Reference
// baseline's otp-code template does; any other body fails closed with
// ConflictError rather than guessing. Two or more matches also return
// ConflictError: clear the capture between sends. A match whose delivered
// expiry has passed returns ConflictError. It changes no state, performs no IO
// and grants no server-side acceptance of the code.
func (c OTPCapture) IdentitytestOtpGet(ctx context.Context, req IdentitytestOtpGetRequest) (IdentitytestOtpGetResult, error) {
	if !testing.Testing() || ctx == nil || c.state == nil || !boundedText(req.Identifier, maxCapturedIdentifier) || req.Purpose != "" && !req.Purpose.IsOTP() {
		return IdentitytestOtpGetResult{}, identity.InvalidInputError{Field: "otp_get"}
	}
	captured, done, err := c.captured(ctx)
	if err != nil {
		return IdentitytestOtpGetResult{}, err
	}
	var match *delivery.CapturedAttempt
	for i := range captured {
		a := captured[i].Attempt
		if a.Recipient != req.Identifier || !a.MessagePurpose.IsOTP() || req.Purpose != "" && a.MessagePurpose != req.Purpose {
			continue
		}
		if match != nil {
			return IdentitytestOtpGetResult{}, identity.ConflictError{}
		}
		match = &captured[i]
	}
	if match == nil {
		return IdentitytestOtpGetResult{}, nil
	}
	otp, ok := capturedCode(match.Attempt, done)
	if !ok || !otp.validUntil.After(time.Now()) {
		return IdentitytestOtpGetResult{}, identity.ConflictError{}
	}
	return IdentitytestOtpGetResult{OTP: otp, Found: true}, nil
}

// DeliveryIntentSelector names one captured message: the exact owning
// capture instance, the byte-exact recipient and the delivery purpose.
type DeliveryIntentSelector struct {
	InstanceID TestInstanceID
	Recipient  string
	Purpose    delivery.MessagePurpose
}

// CapturedDelivery is one captured test message. It was never sent to a
// provider. Body is sensitive test content; formatting is redacted.
type CapturedDelivery struct {
	Channel    delivery.Channel
	Recipient  string
	Body       string
	CapturedAt time.Time
}

// IdentitytestDeliveryCaptureRequest selects one captured message.
type IdentitytestDeliveryCaptureRequest struct{ Selector DeliveryIntentSelector }

// IdentitytestDeliveryCaptureResult carries the message and, for a registered
// OTP purpose whose body is a bare code, that code. OTP is zero otherwise.
type IdentitytestDeliveryCaptureResult struct {
	Message CapturedDelivery
	OTP     CapturedOTP
}

// IdentitytestDeliveryCapture returns the single message in this capture that
// matches the selector. Another instance's ID returns ForbiddenError, like
// IdentitytestOtpClear; no match returns delivery.ErrNotFound; two or more
// matches, or a body over 64 KiB, return ConflictError. It changes no state.
// Unlike IdentitytestOtpGet it also returns a message whose delivered expiry
// has passed; the message is still captured content, but Code on its OTP then
// returns ConflictError.
func (c OTPCapture) IdentitytestDeliveryCapture(ctx context.Context, req IdentitytestDeliveryCaptureRequest) (IdentitytestDeliveryCaptureResult, error) {
	sel := req.Selector
	if !testing.Testing() || ctx == nil || c.state == nil || !validTestInstanceID(sel.InstanceID) || !boundedText(sel.Recipient, maxCapturedIdentifier) || !boundedText(string(sel.Purpose), maxCapturedIdentifier) {
		return IdentitytestDeliveryCaptureResult{}, identity.InvalidInputError{Field: "delivery_capture"}
	}
	c.state.mu.Lock()
	owned := c.state.closed || sel.InstanceID == c.state.id
	c.state.mu.Unlock()
	if !owned {
		return IdentitytestDeliveryCaptureResult{}, identity.ForbiddenError{}
	}
	captured, done, err := c.captured(ctx)
	if err != nil {
		return IdentitytestDeliveryCaptureResult{}, err
	}
	var match *delivery.CapturedAttempt
	for i := range captured {
		a := captured[i].Attempt
		if a.Recipient != sel.Recipient || a.MessagePurpose != sel.Purpose {
			continue
		}
		if match != nil {
			return IdentitytestDeliveryCaptureResult{}, identity.ConflictError{}
		}
		match = &captured[i]
	}
	if match == nil {
		return IdentitytestDeliveryCaptureResult{}, delivery.ErrNotFound
	}
	a := match.Attempt
	if len(a.Body) > maxCapturedBody {
		return IdentitytestDeliveryCaptureResult{}, identity.ConflictError{}
	}
	out := IdentitytestDeliveryCaptureResult{Message: CapturedDelivery{Channel: a.Channel, Recipient: a.Recipient, Body: a.Body, CapturedAt: match.CapturedAt}}
	if a.MessagePurpose.IsOTP() {
		if otp, ok := capturedCode(a, done); ok {
			out.OTP = otp
		}
	}
	return out, nil
}

// captured reads the native capture under the fixture's closure check.
func (c OTPCapture) captured(ctx context.Context) ([]delivery.CapturedAttempt, <-chan struct{}, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	c.state.mu.Lock()
	if c.state.closed {
		c.state.mu.Unlock()
		return nil, nil, identity.ConflictError{}
	}
	sender, done := c.state.sender, c.state.done
	c.state.mu.Unlock()
	captured, err := sender.Captured(ctx)
	if errors.Is(err, delivery.ErrUnavailable) {
		// Cleanup closed the native sender after the fixture check above.
		return nil, nil, identity.ConflictError{}
	}
	if err != nil {
		return nil, nil, err
	}
	return captured, done, nil
}

// capturedCode accepts only a bare code body; templates are not parsed.
func capturedCode(a delivery.Attempt, done <-chan struct{}) (CapturedOTP, bool) {
	if len(a.Body) == 0 || len(a.Body) > maxCapturedOTP {
		return CapturedOTP{}, false
	}
	for i := range len(a.Body) {
		if a.Body[i] <= 0x20 || a.Body[i] >= 0x7f {
			return CapturedOTP{}, false
		}
	}
	return CapturedOTP{done: done, code: a.Body, purpose: a.MessagePurpose, validUntil: a.ValidUntil.UTC()}, true
}

func boundedText(s string, limit int) bool { return len(s) > 0 && len(s) <= limit }

// Format redacts the selected identifier.
func (IdentitytestOtpGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestOtpGetRequest([REDACTED])")
}

// Format redacts the captured OTP.
func (IdentitytestOtpGetResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestOtpGetResult([REDACTED])")
}

// Format redacts the selected recipient.
func (DeliveryIntentSelector) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.DeliveryIntentSelector([REDACTED])")
}

// Format redacts the selected recipient.
func (IdentitytestDeliveryCaptureRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestDeliveryCaptureRequest([REDACTED])")
}

// Format redacts the captured message.
func (CapturedDelivery) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.CapturedDelivery([REDACTED])")
}

// Format redacts the captured message and OTP.
func (IdentitytestDeliveryCaptureResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestDeliveryCaptureResult([REDACTED])")
}

// MarshalJSON and MarshalText deny implicit export of selectors and captured content.
func (IdentitytestOtpGetRequest) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (IdentitytestOtpGetRequest) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (DeliveryIntentSelector) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (DeliveryIntentSelector) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (IdentitytestDeliveryCaptureRequest) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (IdentitytestDeliveryCaptureRequest) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (CapturedOTP) MarshalJSON() ([]byte, error) { return nil, delivery.ErrSerializationForbidden }
func (CapturedOTP) MarshalText() ([]byte, error) { return nil, delivery.ErrSerializationForbidden }
func (IdentitytestOtpGetResult) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (IdentitytestOtpGetResult) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (CapturedDelivery) MarshalJSON() ([]byte, error) { return nil, delivery.ErrSerializationForbidden }
func (CapturedDelivery) MarshalText() ([]byte, error) { return nil, delivery.ErrSerializationForbidden }
func (IdentitytestDeliveryCaptureResult) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (IdentitytestDeliveryCaptureResult) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}

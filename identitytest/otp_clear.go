package identitytest

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"sync"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
)

// TestInstanceID is case-sensitive metadata for one test-owned capture lifetime.
// It grants no production authority. NewOTPCapture issues it; the zero value is
// invalid and callers retain the original value for exact-instance operations.
type TestInstanceID string

// OTPCapture owns one existing native in-memory CaptureSender, not a database,
// queue, provider, mailbox or authentication bypass. Copies share its test
// lifetime. The zero value is invalid. All state is serialized by the native
// capture owner; the small fixture mutex owns only its identity and closure.
type OTPCapture struct{ state *otpCaptureState }

type otpCaptureState struct {
	mu     sync.Mutex
	id     TestInstanceID
	sender *delivery.CaptureSender
	closed bool
	// done is closed at cleanup so returned CapturedOTP values stop working.
	done chan struct{}
}

// NewOTPCapture creates a bounded native test capture for an explicit tenant
// and registers cleanup immediately. It is unavailable outside a test binary.
// Cleanup closes that original sender and drops its payloads without touching
// files, caller snapshots, other captures or native challenge/queue state.
func NewOTPCapture(owner testing.TB, config delivery.CaptureConfig) (OTPCapture, error) {
	if !testing.Testing() || owner == nil || reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil() {
		return OTPCapture{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	id, err := identity.NewSubjectID()
	if err != nil {
		return OTPCapture{}, identity.UnavailableError{}
	}
	sender, err := delivery.NewCaptureSender(config)
	if err != nil {
		return OTPCapture{}, err
	}
	state := &otpCaptureState{id: TestInstanceID(id), sender: sender, done: make(chan struct{})}
	owner.Cleanup(state.close)
	return OTPCapture{state: state}, nil
}

func (s *otpCaptureState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	close(s.done)
	_ = s.sender.Close()
	s.id = ""
}

// InstanceID returns this capture's original opaque identity until cleanup.
func (c OTPCapture) InstanceID() (TestInstanceID, error) {
	if !testing.Testing() || c.state == nil {
		return "", identity.InvalidInputError{Field: "capture"}
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.state.closed {
		return "", identity.ConflictError{}
	}
	return c.state.id, nil
}

// Sender borrows the original native CaptureSender for test composition. It
// deliberately returns that concrete pointer, never a wrapper that would hide
// the native production-rejection marker. Its payload snapshots are explicit
// sensitive outputs; never log them. The pointer remains closed after cleanup.
func (c OTPCapture) Sender() (*delivery.CaptureSender, error) {
	if !testing.Testing() || c.state == nil {
		return nil, identity.InvalidInputError{Field: "capture"}
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.state.closed {
		return nil, identity.ConflictError{}
	}
	return c.state.sender, nil
}

// IdentitytestOtpClearRequest selects the exact existing capture identity.
// The receiver owns the corresponding instance; no global ID registry exists.
type IdentitytestOtpClearRequest struct{ InstanceID TestInstanceID }

// IdentitytestOtpClearResult reports the positive number of removed attempts,
// bounded by native MaxAttempts (at most1024). An empty repeat returns the zero
// result and delivery.ErrNotFound, not a fabricated positive catalog result.
type IdentitytestOtpClearResult struct{ ClearedCount uint32 }

// IdentitytestOtpClear clears only the seven registered native OTP delivery
// purposes in this exact owned in-memory capture. Unknown, unclassified and
// non-OTP messages remain untouched; neither subject nor body classifies OTP.
// It performs no IO, changes no production records and does not invalidate
// server challenges or already returned caller-owned snapshots/credentials.
//
// Calls are safe for concurrency and bounded by native capture limits. Wrong
// instance selection fails closed; cancellation before the native atomic
// mutation returns no effect. Cleanup serializes with the native owner and
// makes the fixture unusable. Empty repeats report delivery.ErrNotFound.
func (c OTPCapture) IdentitytestOtpClear(ctx context.Context, req IdentitytestOtpClearRequest) (IdentitytestOtpClearResult, error) {
	if !testing.Testing() || ctx == nil || c.state == nil || !validTestInstanceID(req.InstanceID) {
		return IdentitytestOtpClearResult{}, identity.InvalidInputError{Field: "otp_clear"}
	}
	if err := ctx.Err(); err != nil {
		return IdentitytestOtpClearResult{}, err
	}
	c.state.mu.Lock()
	if c.state.closed {
		c.state.mu.Unlock()
		return IdentitytestOtpClearResult{}, identity.ConflictError{}
	}
	if req.InstanceID != c.state.id {
		c.state.mu.Unlock()
		return IdentitytestOtpClearResult{}, identity.ForbiddenError{}
	}
	sender := c.state.sender
	c.state.mu.Unlock()
	count, err := sender.ClearOTP(ctx)
	if err != nil {
		return IdentitytestOtpClearResult{}, err
	}
	if count == 0 {
		return IdentitytestOtpClearResult{}, delivery.ErrNotFound
	}
	return IdentitytestOtpClearResult{ClearedCount: count}, nil
}

func validTestInstanceID(id TestInstanceID) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] <= 0x20 || id[i] >= 0x7f {
			return false
		}
	}
	return true
}

// Format withholds the capture's scope and sensitive native state.
func (OTPCapture) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OTPCapture([REDACTED])")
}

// MarshalJSON denies implicit export of the sensitive native capture.
func (OTPCapture) MarshalJSON() ([]byte, error) { return nil, delivery.ErrSerializationForbidden }

// MarshalText denies implicit text and map-key capture export.
func (OTPCapture) MarshalText() ([]byte, error) { return nil, delivery.ErrSerializationForbidden }

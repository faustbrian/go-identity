package otp

import (
	"fmt"
	"log/slog"
	"net/http"
	"reflect"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// SigninContinuation is the closed non-final OTP signin result. The currently
// supported variant is MFASigninContinuation. Nil retains legacy session/denial
// results; neither nil nor a continuation proves current session authority.
//
//sumtype:decl
type SigninContinuation interface {
	signinContinuation()
}

// MFASigninContinuation retains the MFA owner's immutable original continuation
// and capability custody, never a session or a replacement authentication model.
// Zero denies. Copies share the capability owner's one-shot Transfer permission.
// Recovery carries the original metadata with a zero proof. The private closure
// also prevents nested formatting from traversing sensitive owned state.
type MFASigninContinuation struct {
	read func() (mfa.PartialAuthContinuation, capability.Proof)
}

func (MFASigninContinuation) signinContinuation() {}

// Bindings explicitly projects sensitive original metadata and native proof
// custody to trusted composition. It neither reveals nor authenticates proof,
// renews authority, checks current factors, or authorizes session issuance.
func (c MFASigninContinuation) Bindings() (mfa.PartialAuthContinuation, capability.Proof, error) {
	if c.read == nil {
		return mfa.PartialAuthContinuation{}, capability.Proof{}, ErrInvalidAttempt
	}
	continuation, proof := c.read()
	return continuation, proof, nil
}

// NewMFASigninResult constructs a committed non-final result after the native
// owner atomically consumes the OTP and original pre-auth flow with creation of
// the MFA continuation. Construction validates structure only: it does not
// establish commitment, factor eligibility or the capability's authenticity.
// PrimaryProofID must identify the original consuming recovery command.
// No bearer, session, CSRF, cookie metadata or delivery lease may accompany it.
// Only an original error-free uncancelled commit may supply proof; callers must
// withhold it on errors and cancellation. Replay/recovery always use zero proof
// and the original frozen continuation, not a renewed or live replacement.
func NewMFASigninResult(issuance session.IssueResult, recovery SigninRecovery, continuation mfa.PartialAuthContinuation, proof capability.Proof) (SigninResult, error) {
	result := SigninResult{Issuance: issuance, Recovery: recovery,
		Continuation: MFASigninContinuation{read: func() (mfa.PartialAuthContinuation, capability.Proof) { return continuation, proof }}}
	if err := result.ValidateMFAContinuation(); err != nil {
		return SigninResult{}, err
	}
	return result, nil
}

// ValidateMFAContinuation checks the selected non-final shape and original
// recovery correlation without revealing or consuming credentials. Legacy
// session/denial results return ErrInvalidAttempt, remaining unchanged; they are
// not inferred to be partial authentication. Validation is not current authority
// or transport permission; the native owner authenticates durable provenance.
func (r SigninResult) ValidateMFAContinuation() error {
	_, _, err := r.MFAContinuationBindings()
	return err
}

// MFAContinuationBindings validates r exactly as ValidateMFAContinuation does
// and returns the validated continuation scope and proof custody, so trusted
// transport never reads unvalidated bindings. A replayed result returns a zero
// proof. Any refusal returns zero values and ErrInvalidAttempt. It reveals,
// consumes and reauthenticates nothing.
func (r SigninResult) MFAContinuationBindings() (mfa.ContinuationSpec, capability.Proof, error) {
	b, err := r.Recovery.Bindings()
	i := r.Issuance
	if err != nil || i.CommandID != b.Attempt.CommandID || i.CommitOutcome != identity.CommitOutcomeCommitted || i.RetryAfter != 0 || !i.DeliveryValidUntil.IsZero() {
		return mfa.ContinuationSpec{}, capability.Proof{}, ErrInvalidAttempt
	}
	if r.SessionID != "" || i.Session != (session.Session{}) || i.Token != (session.Token{}) || r.CSRFToken != (session.CSRFToken{}) || !reflect.DeepEqual(i.Cookie, http.Cookie{}) {
		return mfa.ContinuationSpec{}, capability.Proof{}, ErrInvalidAttempt
	}
	next, ok := r.Continuation.(MFASigninContinuation)
	if !ok {
		return mfa.ContinuationSpec{}, capability.Proof{}, ErrInvalidAttempt
	}
	continuation, proof, err := next.Bindings()
	if err != nil || i.Replayed && proof != (capability.Proof{}) {
		return mfa.ContinuationSpec{}, capability.Proof{}, ErrInvalidAttempt
	}
	scope, err := continuation.Bindings()
	if err != nil || scope.TenantID != b.Attempt.TenantID || string(scope.PrimaryProofID) != string(b.Attempt.CommandID) || scope.VerificationCommandID != "" || scope.PasskeyCommandID != "" || scope.State != mfa.Pending {
		return mfa.ContinuationSpec{}, capability.Proof{}, ErrInvalidAttempt
	}
	return scope, proof, nil
}

// Format redacts continuation scope and proof custody for every formatting verb.
func (MFASigninContinuation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.MFASigninContinuation(redacted)"))
}

// MarshalJSON denies implicit export; trusted transport owns proof transfer.
func (MFASigninContinuation) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText denies implicit textual export or serialized map-key use.
func (MFASigninContinuation) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// LogValue redacts structured diagnostics without consuming proof custody.
func (MFASigninContinuation) LogValue() slog.Value {
	return slog.StringValue("otp.MFASigninContinuation(redacted)")
}

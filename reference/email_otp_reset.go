package reference

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// EmailOTPResetService borrows the graph's exact selected native workflow.
// It adds only initialized-graph, tenant, deadline and shutdown admission, never
// a token issuer, credential writer, recovery state machine or transaction.
type EmailOTPResetService struct{ read func() *storeState }

var _ otp.PasswordResetService = (*EmailOTPResetService)(nil)
var _ otp.PasswordResetSourceService = (*EmailOTPResetService)(nil)

// EmailOTPReset obtains the explicitly selected native owner without IO.
// Zero, closed and unselected graphs deny; HTTP selection is independent.
func (f FeatureSet) EmailOTPReset() (*EmailOTPResetService, error) {
	if _, err := f.selectedEmailOTPReset(); err != nil {
		return nil, err
	}
	return &EmailOTPResetService{read: func() *storeState { return f.state }}, nil
}

func (f FeatureSet) selectedEmailOTPReset() (*emailOTPResetState, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_email_otp_reset"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.emailOTPReset == nil || s.features.emailOTPReset.config.MigrationPhase != EmailOTPResetValidate {
		return nil, identity.UnavailableError{}
	}
	return s.features.emailOTPReset, nil
}

func (s *EmailOTPResetService) enter(ctx context.Context, tenant identity.TenantID) (context.Context, *emailOTPResetState, func(), error) {
	if s == nil || s.read == nil || s.read() == nil {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_email_otp_reset"}
	}
	state := s.read()
	w, done, err := (composedPasswordReset{state: state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	native := state.features.emailOTPReset
	if native == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return w, native, done, nil
}

// Send delegates original-key issuance or indistinguishable suppression.
func (s *EmailOTPResetService) Send(ctx context.Context, r otp.SendRequest) (otp.SendResult, error) {
	w, n, done, err := s.enter(ctx, r.TenantID)
	if err != nil {
		return otp.SendResult{}, err
	}
	defer done()
	return n.owner.Send(w, r)
}

// KeyedSendReplay forwards the native read-only committed-replay probe, so the
// HTTP reset send route skips only its destination bucket for an exact replay
// of a committed send from the same original browser.
func (s *EmailOTPResetService) KeyedSendReplay(ctx context.Context, r otp.SendRequest) (bool, error) {
	w, n, done, err := s.enter(ctx, r.TenantID)
	if err != nil {
		return false, err
	}
	defer done()
	return n.owner.KeyedSendReplay(w, r)
}

// PasswordReset delegates the actual joint code/capability/browser consumption,
// password screening/replacement and required predecessor session invalidation.
func (s *EmailOTPResetService) PasswordReset(ctx context.Context, r otp.PasswordResetRequest) (otp.PasswordResetResult, error) {
	w, n, done, err := s.enter(ctx, r.TenantID)
	if err != nil {
		return otp.PasswordResetResult{}, err
	}
	defer done()
	return n.owner.PasswordReset(w, r)
}

// RecoverPasswordReset observes only native-authorized original metadata. It
// neither recreates disposed output nor compares codes, hashes or retries reset.
func (s *EmailOTPResetService) RecoverPasswordReset(ctx context.Context, r otp.PasswordResetRecoveryRequest) (otp.PasswordResetResult, error) {
	w, n, done, err := s.enter(ctx, r.TenantID)
	if err != nil {
		return otp.PasswordResetResult{}, err
	}
	defer done()
	return n.owner.RecoverPasswordReset(w, r)
}

// PasswordResetCompletionRateSource borrows the native original-source reader
// only for transport budget input; it grants no protected reset authority.
func (s *EmailOTPResetService) PasswordResetCompletionRateSource(ctx context.Context, tenant identity.TenantID, flow otp.SendFlow, source identity.CommandID, caller authorization.DecisionContext) (identity.UserID, string, time.Duration, error) {
	w, n, done, err := s.enter(ctx, tenant)
	if err != nil {
		return "", "", 0, err
	}
	defer done()
	return n.owner.PasswordResetCompletionRateSource(w, tenant, flow, source, caller)
}

// EmailOTPResetPreAuth obtains the selected lookup-free, mailbox-bound original
// browser issuer. An unbound Prepare denies. No Remember or session is issued.
func (f FeatureSet) EmailOTPResetPreAuth() (IdentifierBoundPreAuthService, error) {
	n, err := f.selectedEmailOTPReset()
	if err != nil {
		return nil, err
	}
	return composedEmailOTPResetPreAuth{composedPreAuth: composedPreAuth{state: f.state, issuer: n.preauth}, owner: n}, nil
}

type composedEmailOTPResetPreAuth struct {
	composedPreAuth
	owner *emailOTPResetState
}

func (f composedEmailOTPResetPreAuth) BindPreAuthIdentifier(ctx context.Context, tenant identity.TenantID, raw string) ([32]byte, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, tenant)
	if err != nil {
		return [32]byte{}, err
	}
	defer done()
	return f.owner.owner.PasswordResetIdentifierBinding(w, tenant, raw)
}
func (f composedEmailOTPResetPreAuth) Prepare(ctx context.Context, input session.PreAuthPrepareInput) (session.PreparedPreAuthIssuance, error) {
	if input.IdentifierBinding == ([32]byte{}) {
		return session.PreparedPreAuthIssuance{}, identity.InvalidInputError{Field: "reference_email_otp_reset_mailbox"}
	}
	return f.composedPreAuth.Prepare(ctx, input)
}

// Format redacts borrowed native custody.
func (*EmailOTPResetService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.EmailOTPResetService(redacted)"))
}

// MarshalJSON rejects implicit native export.
func (*EmailOTPResetService) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// MarshalText rejects implicit native export.
func (*EmailOTPResetService) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

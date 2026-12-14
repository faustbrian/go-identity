package reference

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
)

// FirstPasswordService borrows only the selected real native step-up issuer and
// keyed Set/Recover. It exposes no source replacement, pool, key or proof engine.
// Calls preserve graph initialization, tenant, caller/native deadlines and
// shutdown admission. Retained closed handles deny; no method retries or creates
// a replacement source session, bearer, challenge or password command.
type FirstPasswordService struct{ state *storeState }

var _ password.KeyedFirstPasswordService = (*FirstPasswordService)(nil)

// FirstPassword returns the opt-in native workflow without IO or HTTP selection.
// Obtaining the handle does not initialize storage or admit authentication.
func (f FeatureSet) FirstPassword() (*FirstPasswordService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_first_password"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.firstPassword == nil || s.features.firstPassword.issuer == nil || s.features.firstPassword.keyed == nil {
		return nil, identity.UnavailableError{}
	}
	return &FirstPasswordService{state: s}, nil
}

func (f *FirstPasswordService) enter(ctx context.Context, tenant identity.TenantID) (context.Context, *firstPasswordState, func(), error) {
	if f == nil || f.state == nil {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_first_password"}
	}
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	owner := f.state.features.firstPassword
	if owner == nil || owner.issuer == nil || owner.keyed == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return w, owner, done, nil
}

// Send preserves genuine native original-Email-OTP source/action checks and
// committed step-up issuance. Acceptance is not delivery or password creation.
func (f *FirstPasswordService) Send(ctx context.Context, r otp.SendRequest) (otp.SendResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return otp.SendResult{}, err
	}
	defer done()
	return owner.issuer.Send(w, r)
}

// Set preserves native keyed intent, HIBP, original OTP consumption and atomic
// first material creation. Metadata is never a new authentication credential.
func (f *FirstPasswordService) Set(ctx context.Context, r passwordpg.KeyedFirstPasswordRequest) (passwordpg.KeyedFirstPasswordResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return passwordpg.KeyedFirstPasswordResult{}, err
	}
	defer done()
	return owner.keyed.Set(w, r)
}

// Recover returns only original metadata under the native current query policy,
// without password, code, bearer, issuance, comparison or renewed validity.
func (f *FirstPasswordService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (passwordpg.KeyedFirstPasswordResult, error) {
	w, owner, done, err := f.enter(ctx, q.TenantID)
	if err != nil {
		return passwordpg.KeyedFirstPasswordResult{}, err
	}
	defer done()
	return owner.keyed.Recover(w, q, caller)
}

// SetFirstPassword adapts the portable first-password request to the same
// selected native owner. It does not duplicate or take ownership of secrets.
func (f *FirstPasswordService) SetFirstPassword(ctx context.Context, r password.KeyedFirstPasswordRequest) (password.KeyedFirstPasswordResult, error) {
	result, err := f.Set(ctx, passwordpg.KeyedFirstPasswordRequest(r))
	return password.KeyedFirstPasswordResult(result), err
}

// RecoverFirstPassword returns the same native recovery metadata via the
// portable port, with no additional request, authority or reconciliation.
func (f *FirstPasswordService) RecoverFirstPassword(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (password.KeyedFirstPasswordResult, error) {
	result, err := f.Recover(ctx, q, caller)
	return password.KeyedFirstPasswordResult(result), err
}

func (*FirstPasswordService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.FirstPasswordService(redacted)"))
}
func (*FirstPasswordService) LogValue() slog.Value {
	return slog.StringValue("reference.FirstPasswordService(redacted)")
}
func (*FirstPasswordService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (*FirstPasswordService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

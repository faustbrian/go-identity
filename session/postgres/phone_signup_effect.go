package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// PhoneSignupEffect stages session effects only after the native phone owner
// has consumed the original OTP and created the actual account and verified
// identifier in the same Work. It owns no pool, transaction, callback or bearer.
// Immutable configuration permits independent concurrent Work invocations.
type PhoneSignupEffect struct{ base *OTPSigninEffect }

// Format hides deployment configuration for every formatting verb.
func (*PhoneSignupEffect) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("postgres.PhoneSignupEffect(redacted)"))
}

// MarshalJSON rejects implicit deployment configuration export.
func (*PhoneSignupEffect) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText rejects implicit text or map-key disclosure.
func (*PhoneSignupEffect) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// NewPhoneSignupEffect freezes the closed single-factor phone signup profile
// without IO. Install PhoneSignupIssuanceMigrationSource, original OTP/session
// issuance, phone creation, directory, pre-auth and authorization histories
// before native execution.
// Authorization initialization belongs to its existing owner, not this effect.
func NewPhoneSignupEffect(config Config, profile OTPAdmissionConfig) (*PhoneSignupEffect, error) {
	base, err := NewOTPSigninEffect(config, profile)
	if err != nil {
		return nil, err
	}
	return &PhoneSignupEffect{base: base}, nil
}

// Apply obtains the real newly-created verified recipient from the typed native
// creation owner. A caller cannot supply a recipient assertion instead. The
// original command, checked OTP consumption and complete prospective session
// must agree. Current authority, user/phone, policy and original expiry are
// checked before writing session/family/effect records. Success is provisional:
// the caller must propagate every error so account, OTP, pre-auth and all effects
// roll back together. No credential may be delivered before the sole commit.
func (e *PhoneSignupEffect) Apply(ctx context.Context, work kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, domain *kernel.PhoneEnrollmentDomain) (identity.FeatureReceipt, error) {
	if ctx == nil || e == nil || e.base == nil || domain == nil {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	if err := work.RequireFeatureCommand(ctx, owner, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	record, err := PhoneSignupSession(command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	spec, err := record.Bindings()
	if err != nil || spec.FamilyVersion != 1 {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	recipient, err := domain.SignupCreationRecipient(ctx, work, owner, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	return e.base.applySession(ctx, work, owner, command, recipient, record)
}

// Recover reads only retained session evidence inside the original coordinator's
// recovery invocation. It neither creates an account, rechecks a code, consumes
// pre-auth nor returns a bearer. The coordinator reconciles all participants.
func (e *PhoneSignupEffect) Recover(ctx context.Context, work kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil || e == nil || e.base == nil {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	binding, feature, transition, err := work.FeatureScope(owner)
	if err != nil || feature.Operation != phoneSignupSessionOperation() || transition.BeforeVersion != 0 || transition.AfterVersion != 1 {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	bounded, cancel := context.WithTimeout(ctx, e.base.config.MaximumDuration)
	defer cancel()
	_, status, err := readNativeIssuanceIdentity(bounded, work, e.base.native.schema, binding, transition, phoneSignupIssuanceDigest)
	return status, err
}

func phoneSignupIssuanceDigest(binding [32]byte, user, id, family string, record []byte) [32]byte {
	return nativeIssuanceDigest("identity-session-phone-signup-issuance-v1\x00", binding, user, id, family, record)
}

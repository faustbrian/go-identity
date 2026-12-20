package postgres

import (
	"context"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// NewPasswordTOTPRotationExecutor explicitly selects completed password/TOTP
// sessions alongside the existing verified-password profile. Execution.Profile
// must name the password method and native password credential owner used by
// Sessions. Rotation retains original primary authentication and factor
// provenance; it neither verifies a new TOTP nor renews authentication freshness.
// The original confirmed factor enrollment and authority generation are fenced
// in the same Work as the password, policy, family, source CAS and final checks.
//
// No alternate primary proof, recovery-code, secondary OTP, MFA passkey,
// selected organization, credential continuation or trusted-device profile is
// enabled. Existing single-factor password continuation behavior is unchanged.
// Password-primary provenance does not identify the login identifier;
// this constructor makes no email-versus-phone/username authentication claim.
// Email/phone OTP, magic-link and passkey rotation remain unselected. The default
// constructor is unchanged. Install the native MFA and rotation migrations first.
// Construction performs no IO; borrowed dependencies, exact reader custody and
// concurrent-call semantics match NewRotationExecutor. The caller owns the pool
// and dependencies, which must outlive all calls. Invalid primary selection
// returns ErrInvalidInput; other configuration, execution and recovery errors
// retain NewRotationExecutor's semantics.
func NewPasswordTOTPRotationExecutor(pool *database.Pool, c RotationExecutorConfig) (*RotationExecutor, error) {
	profile := c.Execution.Profile
	if profile.AuthenticationMethod != "password" || profile.CredentialKind != identity.CredentialPassword || profile.CredentialOwner != "identity/password" {
		return nil, session.ErrInvalidInput
	}
	executor, err := NewRotationExecutor(pool, c)
	if err != nil {
		return nil, err
	}
	executor.owned.native.rotationPasswordTOTP = true
	return executor, nil
}

func (r *Repository) checkPasswordTOTPRotationCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if !r.rotationPasswordTOTP {
		return nil
	}
	return r.checkPasswordMFARotationCommit(ctx, w, command)
}

func (r *Repository) checkPasswordMFARotationCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	projection, ok := command.Feature()
	if !ok {
		return session.ErrInvalidSessionCommand
	}
	if projection.Operation != session.RotateOperation() {
		return nil
	}
	native, until, _, err := nativeRotationIntent(command)
	if err != nil {
		return err
	}
	rotation, _ := native.Rotation()
	if rotation.Source.MFAAuthentication() == (session.MFAAuthentication{}) {
		return nil
	}
	source, _ := rotation.Source.Bindings()
	next, _ := rotation.Successor.Bindings()
	binding, feature, life, err := w.FeatureScope(r)
	if err != nil || binding != rotation.Binding || feature.Contributor != r.Descriptor() || feature.Operation != session.RotateOperation() || life != (kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: source.Version, AfterVersion: next.Version}) || r.maximumDuration <= 0 {
		return session.ErrInvalidSessionCommand
	}
	bounded, stop := context.WithTimeout(ctx, r.maximumDuration)
	defer stop()
	admission, err := r.rotationRecordAdmission(rotation.Source, binding)
	if err != nil {
		return err
	}
	if err := r.requireRotationAuthority(bounded, w, rotation.Source, binding); err != nil {
		return err
	}
	if err := RequireSession(bounded, w, Config{Schema: strings.Trim(r.schema, "\""), MaximumDuration: r.maximumDuration}, rotation.Successor); err != nil {
		return err
	}
	// Like the passkey rotation final check, recheck current credential expiry
	// after factor/session waits. Historical password/MFA times are not renewed.
	if _, err := w.RequireActiveCredential(bounded, r, *admission.credential); err != nil {
		return err
	}
	now, err := w.DatabaseTime(bounded)
	if err != nil {
		return err
	}
	if !sessionReadTime(until) || !now.Before(until) || until.After(now.Add(20*time.Second)) || native.ValidateRotationAt(now) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

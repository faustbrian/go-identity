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

// NewPasswordOTPRotationExecutor explicitly selects completed password plus
// secondary-OTP sessions alongside the existing verified-password profile.
// Execution.Profile must select the password method and native password owner
// used by Sessions. Original password and factor provenance, authentication
// freshness, absolute lifetime and resolved remember policy remain unchanged.
// Current verified OTP recipient, enrollment and account-wide factor generation
// are fenced in Apply and final checks in the same Work as the source CAS,
// digest retirement, successor, audit, lifecycle and command receipt.
//
// This does not send, compare or consume an OTP or continuation. TOTP, recovery,
// MFA passkey, selected organization, trusted-device and alternate-primary
// profiles remain unsupported. Single-factor email/phone OTP, magic-link and
// passkey rotation are separate selections; defaults and existing verified-
// password continuation behavior are unchanged. Password provenance does not
// identify the original login identifier, so no email/phone/username claim is
// made here. Install the native MFA and rotation migrations before execution.
// Construction performs no IO. Borrowed dependencies, exact-reader custody,
// concurrent-call semantics and errors follow NewRotationExecutor; the caller
// owns the pool and dependencies, which must outlive all calls. A non-password
// primary selection returns ErrInvalidInput.
func NewPasswordOTPRotationExecutor(pool *database.Pool, c RotationExecutorConfig) (*RotationExecutor, error) {
	profile := c.Execution.Profile
	if profile.AuthenticationMethod != "password" || profile.CredentialKind != identity.CredentialPassword || profile.CredentialOwner != "identity/password" {
		return nil, session.ErrInvalidInput
	}
	executor, err := NewRotationExecutor(pool, c)
	if err != nil {
		return nil, err
	}
	executor.owned.native.rotationPasswordOTP = true
	return executor, nil
}

func (r *Repository) checkPasswordOTPRotationCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if !r.rotationPasswordOTP {
		return nil
	}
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
	if err != nil || admission.credential == nil || admission.factor == nil || admission.factor.Method != "otp" {
		return identity.ForbiddenError{}
	}
	if err := r.requireRotationAuthority(bounded, w, rotation.Source, binding); err != nil {
		return err
	}
	if err := RequireSession(bounded, w, Config{Schema: strings.Trim(r.schema, "\""), MaximumDuration: r.maximumDuration}, rotation.Successor); err != nil {
		return err
	}
	// Like password/TOTP rotation, versions alone do not retain time validity
	// across factor/recipient/session waits. Recheck the original credential and
	// absolute admission without renewing historical authentication.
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

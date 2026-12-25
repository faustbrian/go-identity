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

// NewPasskeyRotationExecutor selects identified single-factor UV passkey
// rotation with the same trusted RP profile and borrowed owned authority as
// Sessions. Deployment, namespace and audience must match Execution.Profile.
// Original authentication, known-empty factor/passkey epochs and absolute
// lifetime are preserved; no assertion, proof or stronger session is created.
// MFA, credential continuation and organization profiles remain unsupported.
// Construction performs no IO. Borrowed dependencies, exact reader custody and
// migrations retain NewRotationExecutor's ownership and concurrency semantics.
func NewPasskeyRotationExecutor(pool *database.Pool, c RotationExecutorConfig, selected PasskeySessionAdmission) (*RotationExecutor, error) {
	profile, base := selected.Profile, c.Execution.Profile
	if !profile.valid() || nilIssueDependency(selected.Authority) || profile.GlobalAuthorityID != base.GlobalAuthorityID || profile.PolicyNamespace != base.PolicyNamespace || profile.Audience != base.Audience {
		return nil, session.ErrInvalidInput
	}
	executor, err := NewRotationExecutor(pool, c)
	if err != nil {
		return nil, err
	}
	executor.owned.native.rotationPasskey = &passkeySessionSelection{freezePasskeyProfile(profile), selected.Authority}
	return executor, nil
}

var _ kernel.FeatureCommitContributor = (*Repository)(nil)

// CheckFeatureCommit repeats explicitly selected native passkey, password/TOTP
// password/OTP or password/recovery rotation admission in the exact final
// invocation, after persistence.
// The original source supplies credential/factor/proof authority; the stored
// successor must match the same command. Original absolute admission and lifetime are
// rechecked after all contributing reads, never renewed. Errors abort Work.
// Canonical revoke-one also rechecks its original source deadline and authority
// after persistence; self-revocation never requires an active successor session.
// Other operations, other methods and unselected repositories remain no-ops.
// This method never stages effects, owns a transaction or reveals credentials.
func (r *Repository) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if r == nil || ctx == nil {
		return session.ErrInvalidSessionCommand
	}
	if projection, ok := command.Feature(); ok && projection.Operation == session.CanonicalRevokeOneOperation() {
		return r.checkCanonicalRevokeOneCommit(ctx, w, command)
	}
	if projection, ok := command.Feature(); ok && projection.Operation == session.CanonicalRevokeFamilyOperation() {
		return r.checkCanonicalFamilyCommit(ctx, w, command)
	}
	if err := r.checkPasswordTOTPRotationCommit(ctx, w, command); err != nil {
		return err
	}
	if err := r.checkPasswordOTPRotationCommit(ctx, w, command); err != nil {
		return err
	}
	if r.rotationPasswordRecovery || r.rotationPasswordSecurityKey && !r.rotationPasswordTOTP {
		if err := r.checkPasswordMFARotationCommit(ctx, w, command); err != nil {
			return err
		}
	}
	if r.rotationPasskey == nil {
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
	source, _ := rotation.Source.Bindings()
	if source.Authentication.Kind != session.AuthenticationVerified || source.Authentication.Proof.Method != "passkey" {
		return nil
	}
	next, _ := rotation.Successor.Bindings()
	binding, feature, life, err := w.FeatureScope(r)
	if err != nil || binding != rotation.Binding || feature.Contributor != r.Descriptor() || feature.Operation != session.RotateOperation() || life != (kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: source.Version, AfterVersion: next.Version}) || r.maximumDuration <= 0 {
		return session.ErrInvalidSessionCommand
	}
	bounded, stop := context.WithTimeout(ctx, r.maximumDuration)
	defer stop()
	admission, err := r.rotationRecordAdmission(rotation.Source, binding)
	if err != nil || !admission.passkey || admission.credential == nil {
		return identity.ForbiddenError{}
	}
	if err := r.requireRotationAuthority(bounded, w, rotation.Source, binding); err != nil {
		return err
	}
	if err := RequireSession(bounded, w, Config{Schema: strings.Trim(r.schema, "\""), MaximumDuration: r.maximumDuration}, rotation.Successor); err != nil {
		return err
	}
	// The locks retain versions, not time. A credential can expire while the
	// factor/RP/session checks wait; fence its original primary expiry afterward.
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

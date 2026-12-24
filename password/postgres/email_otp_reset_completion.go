package passwordpostgres

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

type emailOTPResetCompletion struct {
	service *EmailOTPResetService
	origin  password.EmailOTPResetGrantSpec
	flow    session.PreAuthTransaction
	otp     *otppg.Contributor
	plan    kernel.OTPAttemptPlan
}

func (p *resetCompletionPhase) operation() identity.FeatureOperation {
	if p != nil && p.emailOTP() != nil {
		return identity.OTPPasswordResetOperation()
	}
	return resetOperation()
}

func (p *resetCompletionPhase) inputSpec(command identity.Command) (identity.FeatureCommandSpec, bool) {
	if p != nil && p.emailOTP() != nil {
		return command.OTPPasswordResetInputFeature()
	}
	return command.PasswordResetInputFeature()
}

func (p *resetCompletionPhase) otpPlanMatches(plan *kernel.OTPAttemptPlan) bool {
	if selected := p.emailOTP(); selected != nil {
		return plan != nil && *plan == selected.plan && plan.Mode == kernel.OTPConsume
	}
	return plan == nil
}

func (p *resetCompletionPhase) authorize(now time.Time) error {
	if selected := p.emailOTP(); selected != nil {
		return selected.service.profile.Authorize(p.grant, selected.origin, now)
	}
	return p.profile.Authorize(p.grant, p.origin, now)
}

func (p *resetCompletionPhase) originalIntent(intent kernel.CredentialResetIntent, now time.Time) error {
	if p.emailOTP() == nil {
		return passwordResetOriginalIntent(intent, p.profile, p.origin, p.grant, p.consumption, now)
	}
	payload := p.grant.Payload()
	r, original := intent.Replacement, p.origin
	consumption := p.consumption
	if p.authorize(now) != nil || r.Credential.TenantID != original.TenantID || r.Credential.UserID != original.UserID || r.Credential.ID != original.CredentialID || r.Credential.Version != original.CredentialVersion || r.ExpectedAuthorityVersion != original.CredentialAuthorityVersion || consumption.Purpose != capability.Purpose(identity.OTPPasswordResetOperation().OperationID) || consumption.CapabilityID != payload.ID || consumption.ProofFingerprint == ([32]byte{}) || consumption.ProofFingerprint != p.grant.EnvelopeDigest() || consumption.ReplayKeyVersion == 0 || consumption.ReplayDigest == ([32]byte{}) || consumption.MaxUses != 1 || !consumption.ExpiresAt.Equal(original.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *resetCompletionPhase) originalMaterial(command identity.Command, now time.Time) (kernel.CredentialResetIntent, primitive.EncodedHash, error) {
	if p.emailOTP() == nil {
		return passwordResetOriginalMaterial(command, p.repository.policy, p.profile, p.origin, p.grant, p.consumption, now)
	}
	intent, hash, err := passwordResetMaterial(command, p.repository.policy)
	spec, ok := command.OTPPasswordResetFeature()
	if err != nil || !ok || spec.Operation.OperationID != p.grant.Payload().Operation || p.originalIntent(intent, now) != nil {
		return kernel.CredentialResetIntent{}, primitive.EncodedHash{}, identity.ForbiddenError{}
	}
	return intent, hash, nil
}

func (p *resetCompletionPhase) generateReset(ctx context.Context, admission risk.AuthenticationAdmission) (identity.Command, []risk.Signal, error) {
	if p.emailOTP() == nil {
		return p.repository.generateResetCommandWithCollector(ctx, p.original, p.screening, admission, p.verifier, p.profile, p.origin, p.grant, p.consumption, p.collectReset)
	}
	return p.generateEmailOTPReset(ctx, admission)
}

// Only acknowledged original generation reaches this method. No code or hidden
// capability is consumed separately. The exact submitted compound input remains
// borrowed while existing HIBP and password owners generate prospective material.
// All current fences and one-use effects are independently enforced in final Work.
func (p *resetCompletionPhase) generateEmailOTPReset(ctx context.Context, admission risk.AuthenticationAdmission) (identity.Command, []risk.Signal, error) {
	spec, metadata := p.original.OTPPasswordResetInputFeature()
	candidate, proof, code, cookie, custody := p.original.OTPPasswordResetInputCustody()
	c := p.screening
	if ctx == nil || !metadata || !custody || p.verifier == nil || c.Now == nil || c.Timeout <= 0 || c.Timeout > 10*time.Second {
		return identity.Command{}, nil, fmt.Errorf("selected generation input: %w", password.ErrPasswordWork)
	}
	ctx, stop := context.WithTimeout(ctx, c.Timeout)
	defer stop()
	intent, err := passwordResetIntent(spec)
	if err != nil || p.originalIntent(intent, grantInstant(c.Now(), p.grant)) != nil {
		return identity.Command{}, nil, fmt.Errorf("selected generation intent: %w", identity.ForbiddenError{})
	}
	scope := admission.Prepared().Scope
	if scope.Tenant != string(spec.Binding.TenantID) || scope.Operation != risk.Action(spec.Binding.OperationID) || scope.Attempt != string(spec.Binding.CommandID) || admission.CheckAt(ctx, c.Now()) != nil {
		return identity.Command{}, nil, fmt.Errorf("selected generation scope: %w", password.ErrPasswordWork)
	}
	audiences := p.grant.Payload().Audiences
	if len(audiences) != 1 {
		return identity.Command{}, nil, identity.ForbiddenError{}
	}
	verified, err := p.verifier.Verify(ctx, proof, capability.Purpose(identity.OTPPasswordResetOperation().OperationID), audiences[0])
	if err != nil || verified.EnvelopeDigest() != p.grant.EnvelopeDigest() {
		return identity.Command{}, nil, fmt.Errorf("selected generation proof: %w", identity.ForbiddenError{})
	}
	if p.collectReset != nil {
		challenge := verified.Payload().ID
		if c.Collect != nil || challenge == "" || challenge != p.consumption.CapabilityID {
			return identity.Command{}, nil, fmt.Errorf("selected generation collector: %w", password.ErrPasswordWork)
		}
		c.Collect = func(ctx context.Context, actual risk.Context, borrowed primitive.Secret) ([]risk.Signal, error) {
			return p.collectReset(ctx, spec.Binding, challenge, actual, borrowed)
		}
	}
	hash, facts, err := prepareAuthenticationHash(ctx, c, admission, scope, candidate, "identity.otp.password-reset")
	if err != nil {
		return identity.Command{}, nil, fmt.Errorf("selected generation screening: %w", err)
	}
	command, err := identity.NewFeatureOTPPasswordResetCommand(spec, hash, proof, code, cookie)
	if err != nil {
		return identity.Command{}, nil, password.ErrPasswordWork
	}
	if _, _, err := p.originalMaterial(command, grantInstant(c.Now(), p.grant)); err != nil {
		return identity.Command{}, nil, err
	}
	if err := admission.Check(ctx); err != nil {
		return identity.Command{}, nil, err
	}
	return command, facts, nil
}

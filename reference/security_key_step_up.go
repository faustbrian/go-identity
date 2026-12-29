package reference

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// securityKeyStepUpVersion follows the security-key factor history.
const securityKeyStepUpVersion = migrations.Version(54)

// SecurityKeyStepUpConfiguration selects native security-key step-up proofs
// for organization owner actions. Native.Store, Native.Primary and
// Native.Risk.Evaluation must be absent: the graph supplies the security-key
// WebAuthn store, the actual password/MFA session owner, whose synchronizer
// keys are CSRFKeys, and its protected risk evaluator. Native.Counters must
// be the graph's velocity store and policy, and the request-key and
// coordinator policies the graph's OTP policy.
// Native.OrganizationActions selects the actions; the organization owner
// profiles and HTTPMFASecurityKeyStepUpConfiguration select their use.
type SecurityKeyStepUpConfiguration struct {
	Native   mfapg.SecurityKeyActiveStepUpConfig
	CSRFKeys []session.CSRFKey
}

// Format redacts native cryptographic and policy custody.
func (SecurityKeyStepUpConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SecurityKeyStepUpConfiguration(redacted)"))
}

// MarshalJSON denies implicit sensitive configuration export.
func (SecurityKeyStepUpConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit sensitive configuration export.
func (SecurityKeyStepUpConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyStepUpConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.SecurityKeyStepUpConfiguration(redacted)")
}

// SecurityKeyStepUpRetention keeps user anonymization able to erase the
// security-key step-up proofs a database holds after the step-up is
// deselected. VerificationKeys are the public keys the step-up signed its
// proofs under; keep every key that signed a retained proof, since a proof
// whose key is missing fails erasure closed.
type SecurityKeyStepUpRetention struct {
	VerificationKeys map[string]ed25519.PublicKey
}

// Format redacts the retained verification keys.
func (SecurityKeyStepUpRetention) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SecurityKeyStepUpRetention(redacted)"))
}

// MarshalJSON denies implicit key export.
func (SecurityKeyStepUpRetention) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit key export.
func (SecurityKeyStepUpRetention) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyStepUpRetention) LogValue() slog.Value {
	return slog.StringValue("reference.SecurityKeyStepUpRetention(redacted)")
}

// validateSecurityKeyStepUpRetention checks RetainSecurityKeyStepUpHistory
// and SecurityKeys.RetainedStepUp. The history requires SecurityKeys. The
// retained eraser belongs only to a graph that retains the history with the
// step-up deselected, and such a graph that sweeps MFA material must carry
// it, or anonymization could never complete for a user holding a proof. The
// retained keys must build an eraser whether or not anonymization is
// composed.
func validateSecurityKeyStepUpRetention(c StoreConfiguration, cleanup bool) error {
	if c.RetainSecurityKeyStepUpHistory && c.SecurityKeys == nil {
		return identity.InvalidInputError{Field: "reference_security_key_step_up_history"}
	}
	if c.SecurityKeys == nil {
		return nil
	}
	retained := c.SecurityKeys.RetainedStepUp
	if retained != nil && (!c.RetainSecurityKeyStepUpHistory || c.SecurityKeys.StepUp != nil) {
		return identity.InvalidInputError{Field: "reference_security_key_retained_step_up"}
	}
	// Malformed retained keys fail at startup in every graph, not only when
	// anonymization later builds the eraser from them.
	if retained != nil {
		if _, err := securityKeyStepUpProofEraser(c); err != nil {
			return err
		}
	}
	if c.RetainSecurityKeyStepUpHistory && c.SecurityKeys.StepUp == nil && cleanup && retained == nil {
		return identity.InvalidInputError{Field: "reference_security_key_step_up_history_cleanup"}
	}
	return nil
}

// securityKeyStepUpProofEraser is the retained proof eraser of a graph that
// retains the step-up history with the step-up deselected, or nil.
func securityKeyStepUpProofEraser(c StoreConfiguration) (*mfapg.SecurityKeyStepUpProofEraser, error) {
	if c.SecurityKeys == nil || c.SecurityKeys.RetainedStepUp == nil {
		return nil, nil
	}
	eraser, err := mfapg.NewSecurityKeyStepUpProofEraser(c.SecurityKeys.RetainedStepUp.VerificationKeys)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_security_key_retained_step_up"}
	}
	return eraser, nil
}

func composeSecurityKeyStepUp(c StoreConfiguration, d ReferenceDependencies, evaluation risk.Evaluator) (*mfapg.SecurityKeyActiveStepUpService, error) {
	if c.SecurityKeys == nil || c.SecurityKeys.StepUp == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_security_key_step_up"}
	p := c.SecurityKeys.StepUp
	o := c.OTP
	if d.PostgreSQL == nil || c.Session == nil || c.PasswordVerification == nil || len(p.CSRFKeys) == 0 || o == nil {
		return nil, invalid
	}
	n := p.Native
	if n.Store != nil || n.Primary != nil || n.Risk.Evaluation != (risk.Evaluator{}) || n.MaximumDuration > o.Timeout || n.Counters.Schema != c.Velocity.Schema || n.Counters.CommandCounters == nil || n.Counters.CommandCounters.Policy != c.Velocity.Native.Policy || n.RequestKeys.Policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(n.RequestKeys.Policy.Authorization, o.RequestKeys.Policy.Authorization) {
		return nil, invalid
	}
	for _, policy := range []*kernel.CommandQueryPolicy{n.Coordinator.QueryPolicy, n.Coordinator.AdmissionPolicy} {
		if policy == nil || policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(policy.Authorization, o.RequestKeys.Policy.Authorization) {
			return nil, invalid
		}
	}
	store, err := webauthnpg.New(d.PostgreSQL, webauthnpg.Config{Coordinator: n.Coordinator, PolicyID: c.SecurityKeys.PolicyID, PolicyVersion: c.SecurityKeys.PolicyVersion})
	if err != nil {
		return nil, invalid
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	sessionOwner := sessionpg.SessionServiceConfig{Repository: c.PasswordVerification.Native.Session, Profile: c.PasswordVerification.Native.Profile, Validation: validation}
	primary, err := sessionpg.NewPasswordActiveTOTPPrimarySource(d.PostgreSQL, sessionpg.PasswordActiveTOTPPrimaryConfig{Session: sessionOwner, CSRFKeys: p.CSRFKeys})
	if err != nil {
		return nil, invalid
	}
	n.Store, n.Primary, n.Risk.Evaluation = store, primary, evaluation
	service, err := mfapg.NewSecurityKeyActiveStepUpService(d.PostgreSQL, n)
	if err != nil {
		return nil, invalid
	}
	return service, nil
}

// MFASecurityKeyStepUp returns the selected native security-key step-up for
// organization owner actions. It exposes no route and issues no session.
// Calls require initialized graph custody and an allowed tenant.
func (f FeatureSet) MFASecurityKeyStepUp() (mfa.SecurityKeyStepUpService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_security_key_step_up"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.securityKeyStepUp == nil {
		return nil, identity.UnavailableError{}
	}
	return composedSecurityKeyStepUp{state: s}, nil
}

type composedSecurityKeyStepUp struct{ state *storeState }

func (f composedSecurityKeyStepUp) StepUpOptions(ctx context.Context, r mfa.SecurityKeyStepUpOptionsRequest) (mfa.SecurityKeyStepUpOptionsResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.SecurityKeyStepUpOptionsResult{}, err
	}
	defer done()
	return f.state.features.securityKeyStepUp.StepUpOptions(w, r)
}

func (f composedSecurityKeyStepUp) StepUpVerify(ctx context.Context, r mfa.SecurityKeyStepUpVerifyRequest) (mfa.SecurityKeyStepUpVerifyResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.SecurityKeyStepUpVerifyResult{}, err
	}
	defer done()
	return f.state.features.securityKeyStepUp.StepUpVerify(w, r)
}

func (f composedSecurityKeyStepUp) RecoverStepUpOptions(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.SecurityKeyStepUpOptionsResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.SecurityKeyStepUpOptionsResult{}, err
	}
	defer done()
	return f.state.features.securityKeyStepUp.RecoverStepUpOptions(w, q, caller)
}

func (f composedSecurityKeyStepUp) RecoverStepUpVerify(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.SecurityKeyStepUpVerifyResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.SecurityKeyStepUpVerifyResult{}, err
	}
	defer done()
	return f.state.features.securityKeyStepUp.RecoverStepUpVerify(w, q, caller)
}

var _ mfa.SecurityKeyStepUpService = composedSecurityKeyStepUp{}

package reference

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// SecurityKeyCompletionConfiguration selects native security-key completion
// of password-MFA continuations: assertion verification, the original
// continuation and session issuance in one transaction. It requires
// SecurityKeyConfiguration.Assertion, whose relying party and challenge key
// it verifies against. ConfigurationID pins the immutable session and
// callback semantics; change it when they change. ActiveEnvelopeKeyID seals
// the retained session preparation. RiskKeys protect the retained risk
// admission. Construction performs no IO or callbacks.
type SecurityKeyCompletionConfiguration struct {
	ConfigurationID     string
	PolicyID            string
	ActiveEnvelopeKeyID string
	RiskKeys            []risk.EvidenceKey
	MaximumDuration     time.Duration
}

// Format redacts deployment secrets and correlated configuration.
func (SecurityKeyCompletionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SecurityKeyCompletionConfiguration(redacted)"))
}

// MarshalJSON denies implicit secret-bearing configuration export.
func (SecurityKeyCompletionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyCompletionConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.SecurityKeyCompletionConfiguration(redacted)")
}

func composeSecurityKeyCompletion(c StoreConfiguration, d ReferenceDependencies, lanes *passwordpg.SecurityKeyContinuations, evaluator risk.Evaluator) (*passwordpg.SecurityKeyCompletionService, error) {
	if c.SecurityKeys == nil || c.SecurityKeys.Completion == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_security_key_completion"}
	n := *c.SecurityKeys.Completion
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || d.PostgreSQL == nil || lanes == nil || c.SecurityKeys.Assertion == nil || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil {
		return nil, invalid
	}
	if _, err := passwordSecurityKeyCompletionBearer(c); err != nil {
		return nil, err
	}
	return passwordpg.NewSecurityKeyCompletionService(d.PostgreSQL, passwordpg.SecurityKeyCompletionConfig{
		ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID, ActiveEnvelopeKeyID: n.ActiveEnvelopeKeyID, RiskKeys: n.RiskKeys, MaximumDuration: n.MaximumDuration,
		Signin: c.PasswordSignin.Native, Protocol: c.SecurityKeys.Assertion.Native.Protocol,
		SecurityKeyPolicyID: c.SecurityKeys.PolicyID, SecurityKeyPolicyVersion: c.SecurityKeys.PolicyVersion,
		Evaluation: evaluator, Continuations: lanes,
	}, keys)
}

// passwordSecurityKeyCompletionBearer selects the security-key completion's
// session issuance from the sign-in transport, as password/TOTP does. Bearer
// completion has no HTTP form, so a bearer graph also refuses the HTTP
// security-key options and verify.
func passwordSecurityKeyCompletionBearer(c StoreConfiguration) (bool, error) {
	invalid := identity.InvalidInputError{Field: "reference_security_key_completion_transport"}
	bearer, err := passwordTOTPCompletionBearer(c)
	if err != nil {
		return false, invalid
	}
	if bearer && c.HTTPMFA != nil && (c.HTTPMFA.PasswordSecurityKeyOptions || c.HTTPMFA.PasswordSecurityKeyVerify) {
		return false, invalid
	}
	return bearer, nil
}

// MFASecurityKeyCompletion returns the selected native security-key
// completion workflow. It exposes no route by itself. Calls require
// initialized graph custody and an allowed tenant.
func (f FeatureSet) MFASecurityKeyCompletion() (mfa.SecurityKeyCompletionService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_security_key_completion"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.securityKeyCompletion == nil {
		return nil, identity.UnavailableError{}
	}
	return composedSecurityKeyCompletion{state: s}, nil
}

type composedSecurityKeyCompletion struct{ state *storeState }

func (f composedSecurityKeyCompletion) AssertVerify(ctx context.Context, r mfa.SecurityKeyAssertVerifyRequest) (mfa.SecurityKeyAssertVerifyResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.SecurityKeyAssertVerifyResult{}, err
	}
	defer done()
	return f.state.features.securityKeyCompletion.AssertVerify(w, r)
}

func (f composedSecurityKeyCompletion) RecoverAssertVerify(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.SecurityKeyAssertVerifyResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.SecurityKeyAssertVerifyResult{}, err
	}
	defer done()
	return f.state.features.securityKeyCompletion.RecoverAssertVerify(w, q, caller)
}

var _ mfa.SecurityKeyCompletionService = composedSecurityKeyCompletion{}

func (f composedSecurityKeyCompletion) SecurityKeyVerificationRateSource(ctx context.Context, r mfa.SecurityKeyAssertVerifyRequest) (identity.UserID, string, time.Duration, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return "", "", 0, err
	}
	defer done()
	return f.state.features.securityKeyCompletion.SecurityKeyVerificationRateSource(w, r)
}

package reference

import (
	"context"
	"fmt"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// AdminMFAResetConfiguration explicitly selects native independent approval
// capture and reset. The graph supplies its existing request-key, authorization,
// password/TOTP session, CSRF, audit and outbox owners. Cascade records pending
// consumers only. This selection neither mounts HTTP nor issues recovery
// credentials or sessions. Keep RetainAdminMFAResetHistory when disabling it.
type AdminMFAResetConfiguration struct {
	PolicyID              string
	PolicyVersion         uint64
	AuditRetentionVersion uint64
	ApprovalTTL           time.Duration
	Cascade               kernel.FactorResetCascadePolicy
}

func (AdminMFAResetConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.AdminMFAResetConfiguration(redacted)"))
}
func (AdminMFAResetConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFAResetConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AdminMFAResetService borrows the selected Reference graph's lifetime.
// Each operation invokes the native owner under current policy and original
// possession checks; the handle grants no approval or authentication authority.
type AdminMFAResetService struct{ state *storeState }

type adminMFAResetState struct {
	capture  *sessionpg.AdminMFAResetApprovalCapture
	executor *sessionpg.AdminMFAResetExecutor
}

func validateAdminMFAResetSelection(c StoreConfiguration) error {
	n := c.AdminMFAReset
	if n == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_admin_mfa_reset"}
	if c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil ||
		c.PasswordSignin.TOTP == nil || c.PasswordSignin.Native.Transport != password.CookieSignin ||
		c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil {
		return invalid
	}
	if n.PolicyID == "" || n.PolicyVersion == 0 || n.PolicyVersion != c.OTP.RequestKeys.Policy.PolicyVersion ||
		n.AuditRetentionVersion == 0 || n.ApprovalTTL < time.Second || n.ApprovalTTL > 5*time.Minute {
		return invalid
	}
	if _, err := kernel.FactorResetCascadePolicyField(n.Cascade); err != nil {
		return invalid
	}
	return nil
}

func composeAdminMFAReset(c StoreConfiguration, d ReferenceDependencies) (*adminMFAResetState, error) {
	if err := validateAdminMFAResetSelection(c); err != nil {
		return nil, err
	}
	n := c.AdminMFAReset
	if n == nil {
		return nil, nil
	}
	ordinary, login := c.Session.Native, c.PasswordSignin.Native
	validation := ordinary.Validation
	validation.Clock = ordinary.Execution.Clock
	capture, err := sessionpg.NewAdminMFAResetApprovalCapture(d.PostgreSQL, sessionpg.AdminMFAResetApprovalCaptureConfig{
		Coordinator: c.OTP.Coordinator, RequestKeys: c.OTP.RequestKeys,
		Source: sessionpg.SessionServiceConfig{Repository: ordinary.Execution.Repository, Profile: login.Profile, Validation: validation},
		CSRF:   login.CSRFKey, PolicyID: n.PolicyID, PolicyVersion: n.PolicyVersion,
		AuditRetentionVersion: n.AuditRetentionVersion, ApprovalTTL: n.ApprovalTTL,
	})
	if err != nil {
		return nil, err
	}
	var executor *sessionpg.AdminMFAResetExecutor
	if c.SecurityKeys == nil {
		executor, err = sessionpg.NewAdminMFAResetExecutor(capture, n.Cascade)
	} else {
		var keys *webauthnpg.Store
		keys, err = composeSecurityKeyStore(c, d)
		if err != nil {
			return nil, err
		}
		executor, err = sessionpg.NewAdminMFAResetExecutorWithSecurityKeys(capture, n.Cascade, c.factorProfiles(), keys)
	}
	if err != nil {
		return nil, err
	}
	return &adminMFAResetState{capture: capture, executor: executor}, nil
}

// AdminMFAReset returns the explicitly selected native reset handle.
func (f FeatureSet) AdminMFAReset() (*AdminMFAResetService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.adminMFAReset == nil {
		return nil, identity.UnavailableError{}
	}
	return &AdminMFAResetService{state: f.state}, nil
}

// Capture accepts only the distinct approver's own original cookie and CSRF.
// It returns the native opaque approval locator, never an actor credential.
func (s *AdminMFAResetService) Capture(ctx context.Context, req session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFAResetIntent) (mfa.AdminMFAResetApprovalReference, error) {
	if s == nil || s.state == nil {
		return mfa.AdminMFAResetApprovalReference{}, identity.UnavailableError{}
	}
	work, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return mfa.AdminMFAResetApprovalReference{}, err
	}
	defer done()
	n := s.state.features.adminMFAReset
	if n == nil {
		return mfa.AdminMFAResetApprovalReference{}, identity.UnavailableError{}
	}
	return n.capture.Capture(work, req, csrf, key, intent)
}

// Execute authenticates the initiating administrator independently and applies
// the approved native reset. The recovery channel is a verified original
// identifier selection; no replacement credential or session is issued.
func (s *AdminMFAResetService) Execute(ctx context.Context, req session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFAResetIntent, approval mfa.AdminMFAResetApprovalReference, recovery kernel.AdminMFAResetRecoveryChannel) (mfa.AdminMFAResetResult, error) {
	if s == nil || s.state == nil {
		return mfa.AdminMFAResetResult{}, identity.UnavailableError{}
	}
	work, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return mfa.AdminMFAResetResult{}, err
	}
	defer done()
	n := s.state.features.adminMFAReset
	if n == nil {
		return mfa.AdminMFAResetResult{}, identity.UnavailableError{}
	}
	return n.executor.Execute(work, req, csrf, key, intent, approval, recovery)
}

// Recover reads the original keyed result under current command-query policy.
// It does not rerun reset or require the obsolete initiating session.
func (s *AdminMFAResetService) Recover(ctx context.Context, query identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.AdminMFAResetResult, error) {
	if s == nil || s.state == nil {
		return mfa.AdminMFAResetResult{}, identity.UnavailableError{}
	}
	work, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return mfa.AdminMFAResetResult{}, err
	}
	defer done()
	n := s.state.features.adminMFAReset
	if n == nil {
		return mfa.AdminMFAResetResult{}, identity.UnavailableError{}
	}
	return n.executor.Recover(work, query, caller)
}

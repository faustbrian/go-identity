package reference

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// Versions of the self-service security-key removal history, after the
// step-up proof storage.
const (
	securityKeyStepUpTargetVersion         = securityKeyStepUpVersion + 1
	securityKeyStepUpTargetValidateVersion = securityKeyStepUpVersion + 2
	securityKeyRemovalVersion              = securityKeyStepUpVersion + 3
)

// SecurityKeyRemovalConfiguration selects the account holder's own removal of
// a confirmed security key. The graph supplies the current-session owner
// (the step-up's password/MFA session with its CSRFKeys), the session effect
// that revokes the subject's sessions and, with EmailRecovery, the native
// email recovery owner a last-factor removal must keep; EmailRecovery
// requires the graph's emailed password reset. Without it, removing the
// account's last active factor is refused. MaximumAge bounds the
// factor-management proof and PrimaryMaximumAge the session's primary
// authentication, each positive and at most five minutes.
type SecurityKeyRemovalConfiguration struct {
	MaximumAge, PrimaryMaximumAge time.Duration
	EmailRecovery                 bool
}

// Format redacts deployment policy.
func (SecurityKeyRemovalConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SecurityKeyRemovalConfiguration(redacted)"))
}

// MarshalJSON denies implicit configuration export.
func (SecurityKeyRemovalConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit configuration export.
func (SecurityKeyRemovalConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyRemovalConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.SecurityKeyRemovalConfiguration(redacted)")
}

// validateSecurityKeyRemovalSelection checks that factor-management step-up
// proofs and their only consumer are selected together, and that a retained
// removal history keeps the step-up history it extends.
func validateSecurityKeyRemovalSelection(c StoreConfiguration) error {
	invalid := identity.InvalidInputError{Field: "reference_security_key_removal"}
	if c.RetainSecurityKeyRemovalHistory && (c.SecurityKeys == nil || c.SecurityKeys.StepUp == nil && !c.RetainSecurityKeyStepUpHistory) {
		return invalid
	}
	if c.SecurityKeys == nil {
		return nil
	}
	factorUpdate := c.SecurityKeys.StepUp != nil && c.SecurityKeys.StepUp.Native.FactorUpdate
	if factorUpdate != (c.SecurityKeys.Removal != nil) {
		return invalid
	}
	return nil
}

func composeSecurityKeyRemoval(c StoreConfiguration, d ReferenceDependencies, stepup *mfapg.SecurityKeyActiveStepUpService, reset *passwordpg.ResetService) (*mfapg.SecurityKeyFactorUpdateService, error) {
	if c.SecurityKeys == nil || c.SecurityKeys.Removal == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_security_key_removal"}
	p := c.SecurityKeys.Removal
	if stepup == nil || c.SecurityKeys.StepUp == nil || d.PostgreSQL == nil || c.Session == nil || c.PasswordVerification == nil || p.EmailRecovery && reset == nil {
		return nil, invalid
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	sessionOwner := sessionpg.SessionServiceConfig{Repository: c.PasswordVerification.Native.Session, Profile: c.PasswordVerification.Native.Profile, Validation: validation}
	primary, err := sessionpg.NewPasswordActiveTOTPPrimarySource(d.PostgreSQL, sessionpg.PasswordActiveTOTPPrimaryConfig{Session: sessionOwner, CSRFKeys: c.SecurityKeys.StepUp.CSRFKeys})
	if err != nil {
		return nil, invalid
	}
	effects, err := sessionpg.NewMFAFactorUpdateSessionEffect(c.PasswordVerification.Native.Session, c.PasswordVerification.Native.Profile)
	if err != nil {
		return nil, invalid
	}
	native := mfapg.SecurityKeyFactorUpdateConfig{Primary: primary, Sessions: effects, MaximumAge: p.MaximumAge, PrimaryMaximumAge: p.PrimaryMaximumAge}
	if p.EmailRecovery {
		native.RemovalRecoveryPath = auth.RecoveryPathEmail
		if native.RemovalRecovery, err = passwordpg.NewFactorRemovalRecoverySource(reset); err != nil {
			return nil, invalid
		}
	}
	service, err := mfapg.NewSecurityKeyFactorUpdateService(stepup, native)
	if err != nil {
		return nil, invalid
	}
	return service, nil
}

// requireSecurityKeyRemovalMigrations refuses the selected removal until the
// MFA receipts are compatible, the four step-up target CHECKs are validated
// (version 56, not only added NOT VALID by version 55) and the removal effect
// table exists. It reads catalog metadata only and repairs nothing.
func (s StoreSet) requireSecurityKeyRemovalMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/mfa/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, securityKeyRemovalReadySQL).Scan(&ready); err != nil || !ready {
		return checkFailure(ctx, err)
	}
	return nil
}

const securityKeyRemovalReadySQL = `SELECT
 (SELECT count(*) FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity_mfa.security_key_factor_verifications') AND c.contype='c' AND c.convalidated
   AND c.conname IN('security_key_factor_verifications_target_format','security_key_factor_verifications_used_purpose_check','security_key_factor_verifications_one_record','security_key_factor_verifications_target_use'))=4
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity_mfa.security_key_factor_verifications') AND c.conname='security_key_factor_verifications_used_purpose_check'
   AND position('identity.mfa.factor-update' IN pg_catalog.pg_get_constraintdef(c.oid))>0)
 AND pg_catalog.to_regclass('identity_mfa.security_key_factor_update_effects') IS NOT NULL`

// MFASecurityKeyFactorManagement returns the selected self-service
// security-key removal. It exposes no route. Calls require initialized graph
// custody and an allowed tenant.
func (f FeatureSet) MFASecurityKeyFactorManagement() (mfa.FactorManagementService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_security_key_removal"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.securityKeyRemoval == nil {
		return nil, identity.UnavailableError{}
	}
	return composedSecurityKeyRemoval{state: s}, nil
}

type composedSecurityKeyRemoval struct{ state *storeState }

func (f composedSecurityKeyRemoval) FactorUpdate(ctx context.Context, r mfa.FactorUpdateRequest) (mfa.FactorUpdateResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.FactorUpdateResult{}, err
	}
	defer done()
	return f.state.features.securityKeyRemoval.FactorUpdate(w, r)
}

func (f composedSecurityKeyRemoval) RecoverFactorUpdate(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.FactorUpdateResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.FactorUpdateResult{}, err
	}
	defer done()
	return f.state.features.securityKeyRemoval.RecoverFactorUpdate(w, q, caller)
}

var _ mfa.FactorManagementService = composedSecurityKeyRemoval{}

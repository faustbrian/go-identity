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

// Versions of the security-key disable history, after the removal effect
// table: expand, validate, then cut over to the canonical CHECK names.
const (
	securityKeyDisableVersion         = securityKeyRemovalVersion + 1
	securityKeyDisableValidateVersion = securityKeyRemovalVersion + 2
	securityKeyDisableCutoverVersion  = securityKeyRemovalVersion + 3
)

// SecurityKeyDisableConfiguration selects the account holder's own MFA
// disable over their sole confirmed security key. The graph supplies the
// current-session owner (the step-up's password/MFA session with its
// CSRFKeys), the disable session effect that revokes the subject's sessions
// and the native email recovery owner disable must keep, so it requires the
// graph's emailed password reset. MaximumAge bounds the disable-purpose
// step-up proof and PrimaryMaximumAge the session's primary authentication,
// each positive and at most five minutes.
type SecurityKeyDisableConfiguration struct {
	MaximumAge, PrimaryMaximumAge time.Duration
}

// Format redacts deployment policy.
func (SecurityKeyDisableConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SecurityKeyDisableConfiguration(redacted)"))
}

// MarshalJSON denies implicit configuration export.
func (SecurityKeyDisableConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit configuration export.
func (SecurityKeyDisableConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyDisableConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.SecurityKeyDisableConfiguration(redacted)")
}

// validateSecurityKeyDisableSelection checks that disable-purpose step-up
// proofs and their only consumer are selected together, and that the disable
// history, selected or retained, keeps the removal history it extends.
func validateSecurityKeyDisableSelection(c StoreConfiguration) error {
	invalid := identity.InvalidInputError{Field: "reference_security_key_disable"}
	removal := c.RetainSecurityKeyRemovalHistory || c.SecurityKeys != nil && c.SecurityKeys.Removal != nil
	if c.RetainSecurityKeyDisableHistory && (c.SecurityKeys == nil || !removal) {
		return invalid
	}
	if c.SecurityKeys == nil {
		return nil
	}
	disable := c.SecurityKeys.StepUp != nil && c.SecurityKeys.StepUp.Native.Disable
	if disable != (c.SecurityKeys.Disable != nil) || disable && !removal {
		return invalid
	}
	return nil
}

func composeSecurityKeyDisable(c StoreConfiguration, d ReferenceDependencies, stepup *mfapg.SecurityKeyActiveStepUpService, reset *passwordpg.ResetService) (*mfapg.SecurityKeyDisableService, error) {
	if c.SecurityKeys == nil || c.SecurityKeys.Disable == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_security_key_disable"}
	p := c.SecurityKeys.Disable
	if stepup == nil || c.SecurityKeys.StepUp == nil || d.PostgreSQL == nil || c.Session == nil || c.PasswordVerification == nil || reset == nil {
		return nil, invalid
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	sessionOwner := sessionpg.SessionServiceConfig{Repository: c.PasswordVerification.Native.Session, Profile: c.PasswordVerification.Native.Profile, Validation: validation}
	primary, err := sessionpg.NewPasswordActiveTOTPPrimarySource(d.PostgreSQL, sessionpg.PasswordActiveTOTPPrimaryConfig{Session: sessionOwner, CSRFKeys: c.SecurityKeys.StepUp.CSRFKeys})
	if err != nil {
		return nil, invalid
	}
	effects, err := sessionpg.NewMFADisableSessionEffect(c.PasswordVerification.Native.Session, c.PasswordVerification.Native.Profile)
	if err != nil {
		return nil, invalid
	}
	recovery, err := passwordpg.NewFactorRemovalRecoverySource(reset)
	if err != nil {
		return nil, invalid
	}
	service, err := mfapg.NewSecurityKeyDisableService(stepup, mfapg.SecurityKeyDisableConfig{Primary: primary, Sessions: effects, RecoveryPath: auth.RecoveryPathEmail, Recovery: recovery, MaximumAge: p.MaximumAge, PrimaryMaximumAge: p.PrimaryMaximumAge})
	if err != nil {
		return nil, invalid
	}
	return service, nil
}

// requireSecurityKeyDisableMigrations refuses the selected disable until the
// MFA receipts are compatible and the cutover (version 60) has left exactly
// the canonical CHECKs: validated, admitting identity.mfa.disable, with the
// validated disable_target CHECK and no *_v2 replacement left. Versions 58
// and 59 alone keep the old CHECKs, which still refuse disable. It reads
// catalog metadata only and repairs nothing.
func (s StoreSet) requireSecurityKeyDisableMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/mfa/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, securityKeyDisableReadySQL).Scan(&ready); err != nil || !ready {
		return checkFailure(ctx, err)
	}
	return nil
}

const securityKeyDisableReadySQL = `WITH k AS (SELECT c.conname,c.convalidated,pg_catalog.pg_get_constraintdef(c.oid) AS def FROM pg_catalog.pg_constraint c
  WHERE c.contype='c' AND c.conrelid IN(pg_catalog.to_regclass('identity_mfa.security_key_factor_verifications'),pg_catalog.to_regclass('identity_mfa.security_key_factor_update_effects')))
SELECT
 (SELECT count(*) FROM k WHERE k.convalidated AND k.conname IN('security_key_factor_verifications_used_purpose_check','security_key_factor_verifications_target_use','security_key_factor_update_effects_purpose_check','security_key_factor_update_effects_disable_target')
   AND (k.conname='security_key_factor_update_effects_disable_target' OR position('identity.mfa.disable' IN k.def)>0))=4
 AND NOT EXISTS(SELECT 1 FROM k WHERE k.conname LIKE '%\_v2')`

// MFASecurityKeyDisable returns the selected security-key MFA disable. It
// exposes no route. Calls require initialized graph custody and an allowed
// tenant.
func (f FeatureSet) MFASecurityKeyDisable() (mfa.DisableService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_security_key_disable"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.securityKeyDisable == nil {
		return nil, identity.UnavailableError{}
	}
	return composedSecurityKeyDisable{state: s}, nil
}

type composedSecurityKeyDisable struct{ state *storeState }

func (f composedSecurityKeyDisable) Disable(ctx context.Context, r mfa.DisableRequest) (mfa.DisableResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, r.TenantID)
	if err != nil {
		return mfa.DisableResult{}, err
	}
	defer done()
	return f.state.features.securityKeyDisable.Disable(w, r)
}

func (f composedSecurityKeyDisable) RecoverDisable(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.DisableResult, error) {
	w, done, err := composedPasswordReset(f).enter(ctx, q.TenantID)
	if err != nil {
		return mfa.DisableResult{}, err
	}
	defer done()
	return f.state.features.securityKeyDisable.RecoverDisable(w, q, caller)
}

var _ mfa.DisableService = composedSecurityKeyDisable{}

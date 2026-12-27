package reference

import (
	"context"
	"errors"
	"fmt"
	"slices"

	authentication "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// MFAOTPActiveStepUpConfiguration selects native action-bound OTP proof
// issuance, not enrollment/login fallback or HTTP. Native.Primary/Issuance must
// be absent: the graph supplies actual owners. Policy is consuming-only
// PurposeStepUp. Delivery templates and retained keys use this same graph.
type MFAOTPActiveStepUpConfiguration struct {
	Native mfapg.OTPActiveStepUpConfig
	Policy otp.AttemptPolicy
	// UseStoredLocale reads the original signed-in account's eligible preference
	// for fresh active-action delivery. It requires LocalePreferences but uses a
	// separate read-only password/MFA authority. It does not expand preference
	// writes or select locale lookup for enrollment, replacement or login.
	UseStoredLocale bool
	// FactorManagement selects native OTP rename and atomic session revocation.
	// Email recovery separately enables sole-active-OTP removal. Replacement
	// selects a same-recipient email OTP successor with the configured recovery
	// codes. Primary, Sessions and RemovalRecovery are graph-owned and must be nil.
	// Replacement neither changes ordinary enrollment nor registers an HTTP route.
	FactorManagement *mfapg.FactorUpdateConfig
	// Disable separately selects native sole-active-OTP disable and one/all
	// pending-sibling disposition. Native.AllowedPurposes must include disable.
	// Primary, Sessions and Recovery must be absent; the graph supplies real
	// owners. Email recovery and selected password reset are required. No HTTP
	// route or factor-update capability is selected by this field.
	Disable *mfapg.DisableConfig
	// RecoveryRegeneration selects fresh email-OTP whole-set replacement and
	// session revocation. AllowedPurposes must explicitly include its purpose.
	// Primary and Sessions must be absent; the graph supplies actual owners.
	// This field adds no route, factor management or recovery fallback.
	RecoveryRegeneration *mfapg.RecoveryRegenerationConfig
}

func composeMFAOTPActiveStepUp(c StoreConfiguration, d ReferenceDependencies, state *mfaOTPEnrollmentState, enrollment otppg.MFAEnrollmentIssuerConfig, enrollmentPrimary *passwordpg.MFAEnablePrimarySource, reset *passwordpg.ResetService, locales *localePreferenceState) error {
	invalid := identity.InvalidInputError{Field: "reference_mfa_otp_active"}
	p := c.MFAOTPEnrollment
	if p == nil || p.ActiveStepUp == nil || c.PasswordSignin == nil || c.PasswordSignin.OTP == nil || c.Session == nil || c.PasswordVerification == nil {
		return invalid
	}
	native := p.ActiveStepUp.Native
	// Organization deletion stays TOTP-only until its OTP profile exists.
	if slices.Contains(native.OrganizationActions, auth.Purpose("identity.organization.delete")) {
		return identity.InvalidInputError{Field: "reference_mfa_otp_organization_delete"}
	}
	if native.Primary != nil || native.Issuance != nil {
		return invalid
	}
	if p.ActiveStepUp.UseStoredLocale && !locales.hasPasswordStore() {
		return invalid
	}
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	sessionOwner := sessionpg.SessionServiceConfig{Repository: c.PasswordVerification.Native.Session, Profile: c.PasswordVerification.Native.Profile, Validation: validation}
	primary, err := sessionpg.NewPasswordActiveTOTPPrimarySource(d.PostgreSQL, sessionpg.PasswordActiveTOTPPrimaryConfig{Session: sessionOwner, CSRFKeys: p.CSRFKeys})
	if err != nil {
		return err
	}
	issuerConfig := otppg.MFAActiveIssuerConfig{
		Store: enrollment.Store, Session: enrollment.Session, Delivery: enrollment.Delivery,
		Policy: p.ActiveStepUp.Policy, TemplateID: enrollment.TemplateID, TemplateVersion: enrollment.TemplateVersion,
		ProviderVersion: enrollment.ProviderVersion, LocaleChain: enrollment.LocaleChain, Templates: enrollment.Templates,
	}
	createActive := mfapg.NewOTPActiveStepUpService
	var issuer *otppg.MFAActiveIssuer
	if p.ActiveStepUp.UseStoredLocale {
		execution := c.Session.Native.Execution
		reader, readErr := i18npg.NewPasswordMFAPreferenceReader(d.PostgreSQL, i18npg.PasswordMFAPreferenceReaderConfig{
			Session: sessionOwner, Authorization: execution.Authorization, Clock: execution.Clock,
			PolicyVersion: execution.PolicyVersion, MaximumDuration: execution.Coordinator.MaximumDuration,
		})
		if readErr != nil {
			return invalid
		}
		issuer, err = otppg.NewMFAActiveIssuerForPurposesWithPreferredLocale(issuerConfig, otpIssuerPurposes(native), func(ctx context.Context, tenant identity.TenantID, user identity.UserID, bearer authentication.BearerCredential) (string, error) {
			preference, err := reader.Read(ctx, bearer, i18n.PreferenceKey{TenantID: tenant, SubjectID: user})
			if errors.As(err, new(i18n.PreferenceNotFoundError)) {
				return "", nil
			}
			return preference.Locale, err
		})
		createActive = mfapg.NewOTPActiveStepUpServiceWithPreparedGeneration
	} else {
		issuer, err = otppg.NewMFAActiveIssuerForPurposes(issuerConfig, otpIssuerPurposes(native))
	}
	if err != nil {
		return err
	}
	native.Primary, native.Issuance = primary, issuer
	state.active, err = createActive(state.enable, native)
	state.organizationActions = len(native.OrganizationActions) != 0
	if err != nil {
		return err
	}
	state.activeIssuer = issuer
	if selected := p.ActiveStepUp.RecoveryRegeneration; selected != nil {
		if selected.Primary != nil || selected.Sessions != nil {
			return invalid
		}
		effects, e := sessionpg.NewMFARecoverySessionEffect(c.PasswordVerification.Native.Session, c.PasswordVerification.Native.Profile)
		if e != nil {
			return e
		}
		regeneration := *selected
		regeneration.Primary, regeneration.Sessions = primary, effects
		state.regenerate, err = mfapg.NewOTPRecoveryRegenerationService(state.enable, state.active, regeneration)
		if err != nil {
			return err
		}
	}
	if selected := p.ActiveStepUp.FactorManagement; selected != nil {
		if selected.Primary != nil || selected.Sessions != nil || selected.RemovalRecovery != nil ||
			selected.RemovalRecoveryPath != 0 && selected.RemovalRecoveryPath != auth.RecoveryPathEmail {
			return invalid
		}
		effects, e := sessionpg.NewMFAFactorUpdateSessionEffect(c.PasswordVerification.Native.Session, c.PasswordVerification.Native.Profile)
		if e != nil {
			return e
		}
		management := *selected
		// Native management commits its configuration identity to the command.
		// Keep the ordinary owner unchanged so retained rename/removal can recover.
		management.Replacement = nil
		management.Primary, management.Sessions = primary, effects
		if management.RemovalRecoveryPath == auth.RecoveryPathEmail {
			management.RemovalRecovery, err = passwordpg.NewFactorRemovalRecoverySource(reset)
			if err != nil {
				return err
			}
		}
		state.manage, err = mfapg.NewOTPFactorUpdateService(state.enable, state.active, management)
		if err != nil {
			return err
		}
		if selected.Replacement != nil {
			replacement := *selected.Replacement
			management.Replacement = &replacement
			state.replacement, err = composeMFAOTPReplacement(c, state, enrollment, enrollmentPrimary, primary, management)
			if err != nil {
				return err
			}
		}
	}
	if selected := p.ActiveStepUp.Disable; selected != nil {
		if selected.Primary != nil || selected.Sessions != nil || selected.Recovery != nil || selected.RecoveryPath != auth.RecoveryPathEmail {
			return invalid
		}
		effects, e := sessionpg.NewMFADisableSessionEffect(c.PasswordVerification.Native.Session, c.PasswordVerification.Native.Profile)
		if e != nil {
			return e
		}
		recovery, e := passwordpg.NewFactorRemovalRecoverySource(reset)
		if e != nil {
			return e
		}
		disable := *selected
		disable.Primary, disable.Sessions, disable.Recovery = primary, effects, recovery
		state.disable, err = mfapg.NewOTPDisableService(state.enable, state.active, disable)
		if err != nil {
			return err
		}
	}
	return nil
}

// Format redacts signing and borrowed native configuration.
func (MFAOTPActiveStepUpConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.MFAOTPActiveStepUpConfiguration(redacted)"))
}

// MarshalJSON rejects implicit configuration export.
func (MFAOTPActiveStepUpConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText rejects implicit configuration export.
func (MFAOTPActiveStepUpConfiguration) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// otpIssuerPurposes is the OTP challenge issuer's closed action selection:
// the step-up's MFA purposes and its organization owner actions. With no
// organization action it is exactly the MFA purposes, keeping the issuer's
// configuration identity.
func otpIssuerPurposes(native mfapg.OTPActiveStepUpConfig) []auth.Purpose {
	if len(native.OrganizationActions) == 0 {
		return native.AllowedPurposes
	}
	purposes := slices.Clone(native.AllowedPurposes)
	if len(purposes) == 0 {
		purposes = []auth.Purpose{"identity.mfa.factor-update"}
	}
	return append(purposes, native.OrganizationActions...)
}

package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// Rebase controlled structural fixtures to one deployment. These records prove
// native method selection only; genuine issuance and private reader custody are
// exercised by the PostgreSQL Reference consumer, not manufactured here.
func unifiedRotationPossessionRecord(t *testing.T, record session.Session, profile OTPAdmissionConfig) session.Session {
	t.Helper()
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: spec.TenantID}, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	authority, _ := spec.Authority.Bindings()
	authority.Global.ScopeKey, authority.Tenant.ScopeKey, authority.User.ScopeKey = keys.Global, keys.Tenant, keys.User
	authority.Identifier.ScopeKey, authority.Credential.ScopeKey = keys.Identifier, keys.Credential
	spec.Authority, err = session.NewAuthoritySnapshot(authority)
	if err != nil {
		t.Fatal(err)
	}
	var selected session.Session
	if spec.Authentication.Kind == session.AuthenticationOTP {
		selected, err = session.NewSessionWithOTPAndCSRF(spec, record.OTPAuthentication(), record.CSRFState())
	} else {
		selected, err = session.NewSessionWithMagicLinkAndCSRF(spec, record.MagicLinkAuthentication(), record.CSRFState())
	}
	if err != nil {
		t.Fatal(err)
	}
	return selected
}

func TestSelectedPasswordTOTPRotationKeepsEachOriginalMethodOwner(t *testing.T) {
	pool, config, _, otp := singleFactorRotationComposition(t)
	totpRequest, profile := passwordTOTPRotationFixture(t)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	otp.GlobalAuthorityID = profile.GlobalAuthorityID
	executor, err := NewPasswordTOTPAndOTPRotationExecutor(pool, config, otp)
	if err != nil {
		t.Fatal("selected multi-method rotation composition rejected", err)
	}
	otpRequest, _, _ := otpRotationFixture(t)
	for _, test := range []struct {
		name    string
		request session.RotationRequest
	}{
		{"password-totp", totpRequest},
		{"email-otp", otpRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			command, _ := test.request.Command()
			rotation, _ := command.Rotation()
			if test.name == "email-otp" {
				rotation.Source = unifiedRotationPossessionRecord(t, rotation.Source, otp)
			}
			admission, err := executor.owned.native.rotationRecordAdmission(rotation.Source, rotation.Binding)
			if err != nil {
				t.Fatal("selected original method was denied", err)
			}
			if test.name == "password-totp" {
				factor, _ := rotation.Source.MFAAuthentication().Bindings()
				if admission.credential == nil || admission.identifier != nil || admission.factor == nil || *admission.factor != factor {
					t.Fatal("TOTP refresh lost its original password or factor owner")
				}
			} else if admission.credential != nil || admission.identifier == nil || admission.factor != nil {
				t.Fatal("email OTP refresh borrowed password or TOTP authority")
			}
		})
	}
}

func TestSelectedPasswordTOTPRotationDoesNotAdmitOmittedMethods(t *testing.T) {
	pool, config, _, otp := singleFactorRotationComposition(t)
	_, profile := passwordTOTPRotationFixture(t)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	otp.GlobalAuthorityID = profile.GlobalAuthorityID
	executor, err := NewPasswordTOTPAndOTPRotationExecutor(pool, config, otp)
	if err != nil {
		t.Fatal(err)
	}
	magic, _, _ := magicLinkRotationFixture(t)
	phone, _, _ := phoneOTPRotationFixture(t)
	secondary, _ := passwordOTPRotationFixture(t, session.BrowserSession)
	for _, test := range []struct {
		name    string
		request session.RotationRequest
	}{
		{"magic-link", magic},
		{"phone-otp", phone},
		{"secondary-otp", secondary},
	} {
		t.Run(test.name, func(t *testing.T) {
			command, _ := test.request.Command()
			rotation, _ := command.Rotation()
			if test.name != "secondary-otp" {
				rotation.Source = unifiedRotationPossessionRecord(t, rotation.Source, otp)
			}
			if _, err := executor.owned.native.rotationRecordAdmission(rotation.Source, rotation.Binding); err == nil {
				t.Fatal("an omitted method borrowed selected refresh authority")
			}
		})
	}
	defaultOwner, err := NewRotationExecutor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	totp, _ := passwordTOTPRotationFixture(t)
	email, _, _ := otpRotationFixture(t)
	for _, request := range []session.RotationRequest{totp, email} {
		command, _ := request.Command()
		rotation, _ := command.Rotation()
		if rotation.Source.OTPAuthentication() != (session.OTPAuthentication{}) {
			rotation.Source = unifiedRotationPossessionRecord(t, rotation.Source, otp)
		}
		if _, err := defaultOwner.owned.native.rotationRecordAdmission(rotation.Source, rotation.Binding); err == nil {
			t.Fatal("the opt-in constructor widened default refresh authority")
		}
	}
}

func TestSelectedPasswordTOTPRotationRejectsIncompleteOrForeignProfiles(t *testing.T) {
	pool, config, _, otp := singleFactorRotationComposition(t)
	_, profile := passwordTOTPRotationFixture(t)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	otp.GlobalAuthorityID = profile.GlobalAuthorityID
	for _, field := range []string{"missing-otp", "deployment", "namespace", "audience", "primary-method", "primary-kind", "primary-owner", "reader", "pool"} {
		t.Run(field, func(t *testing.T) {
			selected, primary, borrowedPool := otp, config, pool
			want := session.ErrInvalidInput
			switch field {
			case "missing-otp":
				selected = OTPAdmissionConfig{}
			case "deployment":
				selected.GlobalAuthorityID = "other"
			case "namespace":
				selected.PolicyNamespace = "other"
			case "audience":
				selected.Audience = "other"
			case "primary-method":
				primary.Execution.Profile.AuthenticationMethod = "passkey"
			case "primary-kind":
				primary.Execution.Profile.CredentialKind = identity.CredentialPasskey
			case "primary-owner":
				primary.Execution.Profile.CredentialOwner = "other"
			case "reader":
				primary.Sessions = nil
			case "pool":
				borrowedPool = nil
				want = session.ErrInvalidIssuer
			}
			if executor, err := NewPasswordTOTPAndOTPRotationExecutor(borrowedPool, primary, selected); executor != nil || !errors.Is(err, want) {
				t.Fatal("incomplete or foreign native composition was admitted", err)
			}
		})
	}
}

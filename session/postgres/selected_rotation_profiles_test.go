package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// Rebase only the structural unit fixture's deployment keys. Actual passkey
// authentication and protected owner admission remain separate native proofs.
func selectedRotationCredentialRecord(t *testing.T, record session.Session, profile OTPAdmissionConfig) session.Session {
	t.Helper()
	s, _ := record.Bindings()
	a, _ := s.Authority.Bindings()
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: s.TenantID}, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	a.Global.ScopeKey, a.Tenant.ScopeKey, a.User.ScopeKey, a.Identifier.ScopeKey, a.Credential.ScopeKey = keys.Global, keys.Tenant, keys.User, keys.Identifier, keys.Credential
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	var restored session.Session
	if record.CSRFState() == (session.CSRFState{}) {
		restored, err = session.NewSession(s)
	} else {
		restored, err = session.NewSessionWithCSRF(s, record.CSRFState())
	}
	if err != nil {
		t.Fatal(err)
	}
	return restored
}

func TestSelectedSingleFactorRotationProfilesAdmitOnlySelectedMethods(t *testing.T) {
	pool, config, magicLink, otp := singleFactorRotationComposition(t)
	magicRequest, _, _ := magicLinkRotationFixture(t)
	otpRequest, _, _ := otpRotationFixture(t)
	passkeyRequest, _, passkeyProfile, _ := passkeyRotationFixture(t)
	magicCommand, _ := magicRequest.Command()
	magicRotation, _ := magicCommand.Rotation()
	otpCommand, _ := otpRequest.Command()
	otpRotation, _ := otpCommand.Rotation()
	passkeyCommand, _ := passkeyRequest.Command()
	passkeyRotation, _ := passkeyCommand.Rotation()
	passkeyRecord := selectedRotationCredentialRecord(t, passkeyRotation.Source, otp)
	passkeyProfile.GlobalAuthorityID = otp.GlobalAuthorityID
	passwordRecord, passwordCommand, _ := identifierSessionFixture(t)
	passwordRecord = selectedRotationCredentialRecord(t, passwordRecord, otp)
	passwordSpec, _ := passwordRecord.Bindings()
	passwordBinding := passwordCommand.Binding
	passwordBinding.RecordID = passwordSpec.SessionID
	for _, selected := range []struct {
		name                string
		magic, otp, passkey bool
	}{
		{"magic-link", true, false, false},
		{"otp", false, true, false},
		{"passkey", false, false, true},
		{"magic-link-and-otp", true, true, false},
		{"magic-link-and-passkey", true, false, true},
		{"otp-and-passkey", false, true, true},
		{"all", true, true, true},
	} {
		t.Run(selected.name, func(t *testing.T) {
			profiles := SelectedSingleFactorRotationProfiles{}
			linkCopy, otpCopy := magicLink, otp
			owner := &passkeyRotationAuthority{}
			passkeyCopy := PasskeySessionAdmission{Profile: passkeyProfile, Authority: owner}
			if selected.magic {
				profiles.MagicLink = &linkCopy
			}
			if selected.otp {
				profiles.OTP = &otpCopy
			}
			if selected.passkey {
				profiles.Passkey = &passkeyCopy
			}
			executor, err := NewSelectedSingleFactorRotationExecutor(pool, config, profiles)
			if err != nil || executor == nil || executor.sessions != config.Sessions || executor.owned.native.pool != pool || owner.calls != 0 {
				t.Fatal("explicit native composition changed reader, pool or authority ownership", err)
			}
			native := executor.owned.native
			if (native.rotationMagicLink != nil) != selected.magic || (native.rotationOTP != nil) != selected.otp || (native.rotationPasskey != nil) != selected.passkey {
				t.Fatal("native composition enabled an omitted method or lost a selected one")
			}
			if selected.passkey && (native.rotationPasskey.profile != passkeyProfile || native.rotationPasskey.authority != owner || native.rotationPasskey.profile.RPNamespace != "rp-a") {
				t.Fatal("native composition changed the exact trusted RP or borrowed passkey owner")
			}
			// Mutating the caller's optional selections must not retarget any
			// already-composed owner or adopt another RP/authority at execution.
			linkCopy.GlobalAuthorityID, otpCopy.PolicyNamespace = "other-deployment", "other-users"
			passkeyCopy.Profile.RPNamespace, passkeyCopy.Authority = "other-rp", nil
			if selected.magic && *native.rotationMagicLink != magicLink || selected.otp && *native.rotationOTP != otp || selected.passkey && (native.rotationPasskey.profile != passkeyProfile || native.rotationPasskey.authority != owner) {
				t.Fatal("caller mutation changed a frozen native profile")
			}
			if admission, err := native.rotationRecordAdmission(passwordRecord, passwordBinding); err != nil || admission.credential == nil || admission.credential.Credential.Kind != identity.CredentialPassword || admission.identifier != nil || admission.passkey {
				t.Fatal("selected possession profiles changed the existing password authority", err)
			}
			for _, method := range []struct {
				name    string
				record  session.Session
				binding identity.CommandBinding
				allowed bool
			}{
				{"magic-link", magicRotation.Source, magicRotation.Binding, selected.magic},
				{"otp", otpRotation.Source, otpRotation.Binding, selected.otp},
				{"passkey", passkeyRecord, passkeyRotation.Binding, selected.passkey},
			} {
				t.Run(method.name, func(t *testing.T) {
					admission, err := native.rotationRecordAdmission(method.record, method.binding)
					if (err == nil) != method.allowed {
						t.Fatal("native method used an omitted or different selection", err)
					}
					if !method.allowed {
						return
					}
					if method.name == "passkey" {
						if !admission.passkey || admission.credential == nil || admission.identifier != nil || admission.credential.Credential.Kind != identity.CredentialPasskey || admission.credential.Credential.Owner != "passkey" {
							t.Fatal("passkey authority fell back to email possession or password")
						}
					} else if admission.passkey || admission.credential != nil || admission.identifier == nil || admission.identifier.Kind != identity.IdentifierEmail {
						t.Fatal("email possession borrowed password or passkey authority")
					}
				})
			}
		})
	}
}

func TestSelectedSingleFactorRotationProfilesRejectMissingOrConflictingOwners(t *testing.T) {
	pool, config, magicLink, otp := singleFactorRotationComposition(t)
	_, _, passkeyProfile, _ := passkeyRotationFixture(t)
	passkeyProfile.GlobalAuthorityID = otp.GlobalAuthorityID
	owner := &passkeyRotationAuthority{}
	if got, err := NewSelectedSingleFactorRotationExecutor(pool, config, SelectedSingleFactorRotationProfiles{}); got != nil || !errors.Is(err, session.ErrInvalidInput) {
		t.Fatal("empty selected profile set silently became the default constructor", err)
	}
	for _, method := range []string{"magic-link", "otp", "passkey"} {
		for _, mismatch := range []string{"zero", "invalid", "deployment", "namespace", "audience"} {
			t.Run(method+"/"+mismatch, func(t *testing.T) {
				linkCopy, otpCopy := magicLink, otp
				passkeyCopy := PasskeySessionAdmission{Profile: passkeyProfile, Authority: owner}
				profiles := SelectedSingleFactorRotationProfiles{MagicLink: &linkCopy, OTP: &otpCopy, Passkey: &passkeyCopy}
				changed := otp
				switch mismatch {
				case "zero":
					changed = OTPAdmissionConfig{}
				case "invalid":
					changed.Audience = "contains space"
				case "deployment":
					changed.GlobalAuthorityID = "other-deployment"
				case "namespace":
					changed.PolicyNamespace = "other-users"
				case "audience":
					changed.Audience = "other-service"
				}
				switch method {
				case "magic-link":
					linkCopy = MagicLinkAdmissionConfig(changed)
				case "otp":
					otpCopy = changed
				case "passkey":
					passkeyCopy.Profile.GlobalAuthorityID, passkeyCopy.Profile.PolicyNamespace, passkeyCopy.Profile.Audience = changed.GlobalAuthorityID, changed.PolicyNamespace, changed.Audience
				}
				if got, err := NewSelectedSingleFactorRotationExecutor(pool, config, profiles); got != nil || !errors.Is(err, session.ErrInvalidInput) {
					t.Fatal("another valid selected method hid an invalid or conflicting profile", err)
				}
			})
		}
	}
	for _, mode := range []string{"missing-rp", "invalid-rp", "missing-authority", "typed-nil-authority"} {
		t.Run(mode, func(t *testing.T) {
			linkCopy, otpCopy := magicLink, otp
			passkeyCopy := PasskeySessionAdmission{Profile: passkeyProfile, Authority: owner}
			profiles := SelectedSingleFactorRotationProfiles{MagicLink: &linkCopy, OTP: &otpCopy, Passkey: &passkeyCopy}
			switch mode {
			case "missing-rp":
				passkeyCopy.Profile.RPNamespace = ""
			case "invalid-rp":
				passkeyCopy.Profile.RPNamespace = "contains space"
			case "missing-authority":
				passkeyCopy.Authority = nil
			case "typed-nil-authority":
				var absent *passkeyRotationAuthority
				passkeyCopy.Authority = absent
			}
			if got, err := NewSelectedSingleFactorRotationExecutor(pool, config, profiles); got != nil || !errors.Is(err, session.ErrInvalidInput) {
				t.Fatal("another selected method replaced missing native passkey authority", err)
			}
		})
	}
}

func TestSelectedSingleFactorRotationProfilesRedactBorrowedComposition(t *testing.T) {
	profiles := SelectedSingleFactorRotationProfiles{Passkey: &PasskeySessionAdmission{Profile: PasskeyAdmissionConfig{RPNamespace: "private-rp"}, Authority: &passkeyRotationAuthority{}}}
	if _, err := json.Marshal(profiles); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("selected native owner composition was implicitly exported", err)
	}
	if got := fmt.Sprintf("%#v", profiles); got != "postgres.SelectedSingleFactorRotationProfiles(redacted)" {
		t.Fatal("selected native owner formatting was not redacted")
	}
}

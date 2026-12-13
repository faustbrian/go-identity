package reference

import (
	"reflect"
	"slices"
	"testing"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func deviceUseMigrationStores() StoreSet {
	state := &passwordTrustedDeviceUseState{base: &magicLinkTOTPState{config: MagicLinkTOTPCompletionConfig{Session: sessionpg.Config{Schema: "reference_sessions"}}}}
	return StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "reference_risk"}, features: &featureState{passwordTrustedDeviceUse: &passwordTrustedDeviceUseService{state: func() *passwordTrustedDeviceUseState { return state }}}}}
}

func TestTrustedDeviceUseMigrationsPreserveCurrentSelectedPredecessors(t *testing.T) {
	for _, profile := range []struct{ name, record, issuance string }{
		{"password", "session_record_binding_v7", "session_issuances_purpose_v6"},
		{"phone-password", "session_record_binding_v7", "session_issuances_purpose_phone_password_v1"},
		{"recovery", "session_record_binding_v8", "session_issuances_purpose_v6"},
		{"otp-and-verification", "session_record_binding_v9", "session_issuances_purpose_v8"},
		{"passkey-mfa-and-sso", "session_record_binding_passkey_mfa_v1", "session_issuances_purpose_sso_saml_v1"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			prefix, err := passwordTOTPTrustedDeviceMigrationCatalog(t.Context(), []migrationHistory{{namespace: "original-session", guards: []migrationGuard{{schema: "reference_sessions", constraints: []string{"sessions.session_record_binding_v6", "session_issuances.session_issuances_purpose_v6"}}}}})
			if err != nil {
				t.Fatal(err)
			}
			prefix = append(prefix, migrationHistory{namespace: "selected-session-successor", guards: []migrationGuard{{schema: "reference_sessions", constraints: []string{"sessions." + profile.record, "session_issuances." + profile.issuance}}}})
			stores := deviceUseMigrationStores()
			if profile.name == "phone-password" {
				stores.state.features.phoneSignin = &phoneSigninState{trustedDeviceUse: stores.state.features.passwordTrustedDeviceUse}
				stores.state.features.passwordTrustedDeviceUse = nil
			}
			selected, err := stores.trustedDeviceUseMigrationCatalog(t.Context(), prefix)
			if err != nil {
				t.Fatal(err)
			}
			if len(selected) != len(prefix)+4 {
				t.Fatal("remembered-device selection omitted a required native history")
			}
			if !reflect.DeepEqual(prefix, selected[:len(prefix)]) {
				t.Fatal("remembered-device selection rewrote an existing native history")
			}
			device, _ := (mfapg.TrustedDeviceUseMigrationSource{Version: 1}).Load(t.Context())
			record, _ := (sessionpg.TrustedDeviceRecordMigrationSource{Schema: "reference_sessions", Version: 1, PreviousConstraint: profile.record}).Load(t.Context())
			issuance, _ := (sessionpg.TrustedDeviceCompletionMigrationSource{Schema: "reference_sessions", Version: 1, PreviousConstraint: profile.issuance}).Load(t.Context())
			for i, want := range []migrationHistory{{namespace: "identity_mfa_trusted_device_use", history: device}, {namespace: "identity_session_trusted_device_record", history: record}, {namespace: "identity_session_trusted_device_completion", history: issuance}} {
				got := selected[len(prefix)+i]
				if got.namespace != want.namespace || !slices.Equal(got.history, want.history) || len(got.history) != 3 {
					t.Fatal("selected native migration changed its owner or actual predecessor", got.namespace)
				}
				for installed := 0; installed <= 3; installed++ {
					owner := got.owners[1]
					status := got.project(trustedDeviceRevokeMigrationRecords(t, got.history[:installed]))[owner]
					want := MigrationRequired
					if installed == 3 {
						want = MigrationCompatible
					}
					if status.Compatibility != want {
						t.Fatal("partial staged expansion became compatible", got.namespace, installed, status)
					}
				}
			}
		})
	}
}

func TestTrustedDeviceUseRiskMigrationsRequireCompleteIndependentHistory(t *testing.T) {
	prefix, err := passwordTOTPTrustedDeviceMigrationCatalog(t.Context(), []migrationHistory{{namespace: "selected-session", guards: []migrationGuard{{schema: "reference_sessions", constraints: []string{"sessions.session_record_binding_v9", "session_issuances.session_issuances_purpose_v8"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := deviceUseMigrationStores().trustedDeviceUseMigrationCatalog(t.Context(), prefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != len(prefix)+4 {
		t.Fatal("selected device reuse omitted native risk storage expansion")
	}
	got := selected[len(selected)-1]
	if got.namespace != "identity_mfa_trusted_device_use_counters" || len(got.history) != 3 {
		t.Fatal("device reuse risk storage lost its independent three-stage history")
	}
	native, err := (riskpg.TrustedDeviceUseCounterMigrationSource{Schema: "reference_risk", Version: 1}).Load(t.Context())
	if err != nil || !slices.Equal(got.history, native) {
		t.Fatal("Reference changed the selected native Risk migration identity", err)
	}
	for installed := 0; installed <= 3; installed++ {
		status := got.project(trustedDeviceRevokeMigrationRecords(t, got.history[:installed]))["identity/risk/postgres"]
		want := MigrationRequired
		if installed == 3 {
			want = MigrationCompatible
		}
		if status.Compatibility != want {
			t.Fatal("partial risk storage expansion became compatible", installed, status)
		}
	}
}

func TestTrustedDeviceUseMigrationsDenyMissingAndUnsupportedPredecessors(t *testing.T) {
	stores := deviceUseMigrationStores()
	if _, err := stores.trustedDeviceUseMigrationCatalog(t.Context(), nil); err == nil {
		t.Fatal("device reuse selected without original storage/session history")
	}
	prefix, err := passwordTOTPTrustedDeviceMigrationCatalog(t.Context(), []migrationHistory{{namespace: "unsupported-session", guards: []migrationGuard{{schema: "reference_sessions", constraints: []string{"sessions.session_record_binding_v7", "session_issuances.session_issuances_purpose_session_transfer_v1"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stores.trustedDeviceUseMigrationCatalog(t.Context(), prefix); err == nil {
		t.Fatal("unsupported issuance predecessor was silently replaced")
	}
	stores.state.features.passwordTrustedDeviceUse = nil
	unchanged, err := stores.trustedDeviceUseMigrationCatalog(t.Context(), prefix)
	if err != nil || !reflect.DeepEqual(prefix, unchanged) {
		t.Fatal("unselected graph acquired device reuse history")
	}
}

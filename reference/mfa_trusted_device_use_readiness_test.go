package reference

import (
	"reflect"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestTrustedDeviceUseReadinessRequiresCutoverSuccessors(t *testing.T) {
	stores := deviceUseMigrationStores()
	for _, profile := range []struct{ name, record, continuation, issuance string }{
		{"password", "session_record_binding_v7", "session_credential_continuation_v4", "session_issuances_purpose_v6"},
		{"recovery", "session_record_binding_v8", "session_credential_continuation_v5", "session_issuances_purpose_v6"},
		{"otp-and-verification", "session_record_binding_v9", "session_credential_continuation_v6", "session_issuances_purpose_v8"},
		{"passkey-mfa-and-sso", "session_record_binding_passkey_mfa_v1", "session_credential_continuation_passkey_mfa_v1", "session_issuances_purpose_sso_saml_v1"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			predecessors := []string{"sessions." + profile.record, "sessions." + profile.continuation, "session_issuances." + profile.issuance}
			history := migrationHistory{namespace: "selected-session", owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"}, guards: []migrationGuard{{version: 1, schema: "reference_sessions", constraints: slices.Clone(predecessors)}}}
			want := []string{"sessions.session_record_binding_trusted_device_v1", "sessions.session_credential_continuation_trusted_device_v1", "session_issuances.session_issuances_purpose_device_use_v1"}
			got := readinessCatalogGuards(stores.state, history)
			if len(got) != 1 || !reflect.DeepEqual(got[0].constraints, want) {
				t.Fatalf("readiness requires removed constraints after native cutover: got %v, want %v", got, want)
			}
			if !reflect.DeepEqual(history.guards[0].constraints, predecessors) {
				t.Fatal("readiness changed native collision or historical identities")
			}
		})
	}
}

func TestPhoneTrustedDeviceUseReadinessRequiresCutoverSuccessors(t *testing.T) {
	stores := deviceUseMigrationStores()
	stores.state.features.phoneSignin = &phoneSigninState{trustedDeviceUse: stores.state.features.passwordTrustedDeviceUse}
	stores.state.features.passwordTrustedDeviceUse = nil
	history := migrationHistory{namespace: "identity_phone_signin_session", guards: []migrationGuard{{schema: "reference_sessions", constraints: []string{"session_issuances.session_issuances_purpose_phone_password_v1"}}}}
	got := readinessCatalogGuards(stores.state, history)
	if len(got) != 1 || !reflect.DeepEqual(got[0].constraints, []string{"session_issuances.session_issuances_purpose_device_use_v1"}) {
		t.Fatal("phone-only device selection requires its removed issuance predecessor", got)
	}
}

func TestTrustedDeviceUseReadinessPreservesUnselectedAndForeignHistories(t *testing.T) {
	stores := deviceUseMigrationStores()
	history := migrationHistory{namespace: "selected-session", guards: []migrationGuard{{version: 1, schema: "other_sessions", constraints: []string{"sessions.session_record_binding_v7", "sessions.session_credential_continuation_v4", "session_issuances.session_issuances_purpose_v6"}}}}
	if got := readinessCatalogGuards(stores.state, history); !reflect.DeepEqual(got, history.guards) {
		t.Fatal("remembered-device selection changed another session store")
	}
	history.guards[0].schema = "reference_sessions"
	stores.state.features.passwordTrustedDeviceUse = nil
	if got := readinessCatalogGuards(stores.state, history); !reflect.DeepEqual(got, history.guards) {
		t.Fatal("unselected remembered-device use changed readiness")
	}
}

func TestTrustedDeviceUseRiskReadinessRequiresCanonicalCutoverChecks(t *testing.T) {
	stores := deviceUseMigrationStores()
	history := migrationHistory{namespace: "identity_mfa_trusted_device_use_counters", guards: []migrationGuard{{version: 1, schema: "reference_risk", constraints: []string{"counter_windows.counter_windows_trusted_device_use_v1", "counter_snapshots.counter_snapshots_trusted_device_use_v1"}}}}
	want := []string{"counter_windows.counter_windows_dimension_check", "counter_snapshots.counter_snapshots_dimension_check"}
	got := readinessCatalogGuards(stores.state, history)
	if len(got) != 1 || !reflect.DeepEqual(got[0].constraints, want) {
		t.Fatal("risk readiness requires temporary constraints removed by native cutover", got)
	}
	if history.guards[0].constraints[0] != "counter_windows.counter_windows_trusted_device_use_v1" || history.guards[0].constraints[1] != "counter_snapshots.counter_snapshots_trusted_device_use_v1" {
		t.Fatal("risk readiness changed immutable collision identities")
	}
}

func TestTrustedDeviceUseRetainedReadinessDoesNotActivateRuntime(t *testing.T) {
	stores := deviceUseMigrationStores()
	prefix, err := passwordTOTPTrustedDeviceMigrationCatalog(t.Context(), []migrationHistory{{namespace: "selected-session", guards: []migrationGuard{{schema: "reference_sessions", constraints: []string{"sessions.session_record_binding_v7", "sessions.session_credential_continuation_v4", "session_issuances.session_issuances_purpose_v6"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	enabled, err := stores.trustedDeviceUseMigrationCatalog(t.Context(), prefix)
	if err != nil {
		t.Fatal(err)
	}
	stores.state.features.passwordTrustedDeviceUse = nil
	retained, err := stores.retainedTrustedDeviceUseMigrationCatalog(t.Context(), prefix, "reference_sessions")
	if err != nil || !reflect.DeepEqual(retained, enabled) {
		t.Fatal("turning runtime use off discarded installed native history", err)
	}
	want := []string{"sessions.session_record_binding_trusted_device_v1", "sessions.session_credential_continuation_trusted_device_v1", "session_issuances.session_issuances_purpose_device_use_v1"}
	guards := readinessCatalogGuardsForHistory(stores.state, prefix[0], trustedDeviceUseCatalogSchema(retained))
	if len(guards) != 1 || !reflect.DeepEqual(guards[0].constraints, want) {
		t.Fatal("retained schema requires dropped predecessors after runtime opt-out", guards)
	}
	stores.state.features.composed = true
	if service, err := (FeatureSet{state: stores.state}).PasswordTrustedDeviceUse(); err == nil || service != nil {
		t.Fatal("retained native history activated remembered-device use")
	}
}

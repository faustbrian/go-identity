package reference

import (
	"testing"

	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
)

func TestTrustedDeviceRevokeHTTPSelectsNativeAtomicAdmission(t *testing.T) {
	native := ratepg.AtomicSchemaMigration()
	for _, profile := range []string{"unselected", "revoke", "step-up", "both"} {
		t.Run(profile, func(t *testing.T) {
			features := &featureState{migrations: featureMigrationConfig{
				otpSchema: "otp_store", sessionSchema: "session_store", global: "deployment",
			}}
			if profile == "revoke" || profile == "both" {
				features.httpMFATrustedDeviceRevoke = &mfaTrustedDeviceRevokeHTTPState{}
			}
			if profile == "step-up" || profile == "both" {
				features.httpMFAActiveStepUp = &mfaActiveStepUpHTTPState{}
			}
			s := StoreSet{state: &storeState{
				config:   VelocityStoreConfiguration{Schema: "risk_store"},
				httpRate: &httpRateState{},
				features: features,
			}}
			catalog, err := s.migrationCatalog(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range catalog {
				if h.namespace != "identity_http_rate" {
					continue
				}
				if profile == "unselected" {
					if len(h.history) != 1 {
						t.Fatal("unselected MFA changed the ordinary rate prefix")
					}
					return
				}
				if len(h.history) != 2 || h.history[1].UpSQL() != native.Up ||
					h.owners[h.history[1].Version()] != "rate-limit/postgres" {
					t.Fatal("selected MFA route cannot install native atomic admission")
				}
				return
			}
			t.Fatal("HTTP rate migration history absent")
		})
	}
}

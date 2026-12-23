package reference

import (
	"strings"
	"testing"

	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPhoneOTPMigrationsAppendAfterSelectedHistories(t *testing.T) {
	for _, profile := range []string{"otp-only", "password", "username", "phone-password"} {
		t.Run(profile, func(t *testing.T) {
			f := &featureState{migrations: featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "preauth_store", signinSchema: "session_store", global: "deployment"}}
			if profile != "otp-only" {
				f.migrations.passwordSigninSchema = "session_store"
				f.passwordSignin = &passwordpg.SigninService{}
				f.passwordSignup = &passwordpg.SignupService{}
			}
			if profile == "username" {
				f.username = &usernameState{signin: &passwordpg.SigninService{}}
			}
			if profile == "phone-password" {
				f.phoneSignin = &phoneSigninState{owner: &passwordpg.SigninService{}}
			}
			s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: f}}
			before, err := s.migrationCatalog(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			// Metadata only here; real selected HTTPS tests execute native SQL.
			f.phoneOTPSignin = &phoneOTPSigninState{owner: &otppg.PhoneSigninService{}}
			f.migrations.otpSigninFactors = true
			after, err := s.migrationCatalog(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if after[len(after)-1].namespace != "identity_phone_otp_signin_session" {
				t.Fatal("phone OTP has no final native provenance suffix")
			}
			seen := map[string]bool{}
			for _, h := range after {
				if seen[h.namespace] {
					t.Fatal("duplicate physical history", h.namespace)
				}
				seen[h.namespace] = true
				for _, old := range before {
					if old.namespace == h.namespace {
						for i, step := range old.history {
							if i >= len(h.history) || h.history[i] != step {
								t.Fatal("phone OTP rewrote a predecessor", h.namespace)
							}
						}
					}
				}
			}
			for _, old := range before {
				if !seen[old.namespace] {
					t.Fatal("phone OTP removed a predecessor", old.namespace)
				}
			}
			if !seen["identity_username_kernel"] || !seen["identity_mfa"] {
				t.Fatal("phone OTP omitted real normalization/factor authority")
			}
		})
	}
}

func TestPhoneOTPTOTPMigrationsFollowEverySelectedRecordAndOrigin(t *testing.T) {
	for _, profile := range []string{"otp-only", "password", "password-totp"} {
		t.Run(profile, func(t *testing.T) {
			f := &featureState{migrations: featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "preauth_store", signinSchema: "session_store", global: "deployment", otpSigninFactors: true}}
			if profile != "otp-only" {
				f.migrations.passwordSigninSchema = "session_store"
				f.passwordSignin = &passwordpg.SigninService{}
				f.passwordSignup = &passwordpg.SignupService{}
			}
			if profile == "password-totp" {
				f.migrations.passwordMFA, f.migrations.passwordTOTP = true, true
			}
			f.phoneOTPSignin = &phoneOTPSigninState{owner: &otppg.PhoneSigninService{}, totp: &magicLinkTOTPService{}}
			s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: f}}
			catalog, err := s.migrationCatalog(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			position := map[string]int{}
			for i, h := range catalog {
				if _, seen := position[h.namespace]; seen {
					t.Fatal("duplicate physical history", h.namespace)
				}
				position[h.namespace] = i
			}
			for _, required := range []string{"identity_mfa", "identity_capability", "identity_mfa_counters", "identity_magiclink_mfa_session", "identity_phone_otp_signin_session", "identity_phone_otp_mfa_continuation", PhoneOTPMFAIndexMigrationNamespace, "identity_phone_otp_mfa_session"} {
				if _, ok := position[required]; !ok {
					t.Fatal("phone OTP TOTP omitted", required)
				}
			}
			if position["identity_magiclink_mfa_session"] > position["identity_phone_otp_signin_session"] || position["identity_phone_otp_mfa_session"] < position["identity_phone_otp_mfa_continuation"] {
				t.Fatal("phone OTP TOTP histories out of order")
			}
			for _, h := range catalog[position["identity_phone_otp_mfa_session"]+1:] {
				for _, g := range h.guards {
					for _, name := range g.constraints {
						if g.schema == "session_store" && strings.HasPrefix(name, "sessions.session_record_binding_") || strings.HasPrefix(name, "continuations.continuations_origin_purpose_") {
							t.Fatal("record or origin replaced after phone OTP TOTP", h.namespace, name)
						}
					}
				}
			}
			index := catalog[position[PhoneOTPMFAIndexMigrationNamespace]]
			if !index.nativeOnly || !index.nativeAfterReference || len(index.history) != 1 || index.history[0].TransactionMode() != migrations.TransactionModeNone {
				t.Fatal("concurrent confirmed-TOTP index not native-only")
			}
			for _, h := range catalog {
				for _, g := range readinessCatalogGuardsForHistory(s.state, h, "") {
					for _, name := range g.constraints {
						if g.schema == "session_store" && strings.HasPrefix(name, "sessions.session_record_binding_") && name != "sessions.session_record_binding_phone_otp_mfa_v1" ||
							g.schema == "identity_mfa" && strings.HasPrefix(name, "continuations.continuations_origin_purpose_") && name != "continuations.continuations_origin_purpose_phone_otp_v1" {
							t.Fatal("readiness requires a replaced predecessor", h.namespace, name)
						}
					}
				}
			}
		})
	}
	if _, err := (StoreSet{state: &storeState{features: &featureState{}}}).PhoneOTPMFAIndexMigrationSource(); err == nil {
		t.Fatal("unselected phone OTP TOTP exposed its index history")
	}
}

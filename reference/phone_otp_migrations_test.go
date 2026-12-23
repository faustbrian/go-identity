package reference

import (
	"strings"
	"testing"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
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

// Other TOTP origins install their continuation replacements in separate
// ledgers whose versions restart. Phone SMS-code TOTP must still derive the
// exact installed predecessor CHECK and purpose set from every combination.
func TestPhoneOTPTOTPContinuationFollowsSeparateOriginLedgers(t *testing.T) {
	ctx := t.Context()
	load := func(source migrations.Source) []migrations.Migration {
		t.Helper()
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return steps
	}
	var enrollment migrations.Source = mfapg.MigrationSource{Version: 1}
	enrollment = mfapg.ContinuationMigrationSource{Base: enrollment, Version: 2}
	enrollment = mfapg.TOTPFactorMigrationSource{Base: enrollment, Version: 3}
	enrollment = mfapg.RecoveryMigrationSource{Base: enrollment, Version: 4}
	enrollment = mfapg.URIRevealMigrationSource{Base: enrollment, Version: 5}
	enrollment = mfapg.TOTPActivationMigrationSource{Base: enrollment, Version: 6}
	factors := load(mfapg.PasswordContinuationMigrationSource{Base: enrollment, Version: 7})
	last := func(steps []migrations.Migration) []migrations.Migration { return steps[len(steps)-1:] }
	type origin struct{ verification, username, phone, passkey bool }
	for name, profile := range map[string]struct {
		origin
		record, predecessor string
		purposes            []string
	}{
		"password":            {record: "session_record_binding_v7", predecessor: "continuations_origin_purpose_check"},
		"verification-mfa":    {origin: origin{verification: true}, record: "session_record_binding_v7", predecessor: "continuations_origin_purpose_v2", purposes: []string{"identity.email.verification-signin"}},
		"username-totp":       {origin: origin{username: true}, record: "session_record_binding_v7", predecessor: "continuations_origin_purpose_username_v1", purposes: []string{"identity.username.signin"}},
		"phone-password-totp": {origin: origin{phone: true}, record: "session_record_binding_v7", predecessor: "continuations_origin_purpose_phone_v1", purposes: []string{"identity.phone.password-signin"}},
		"passkey-totp":        {origin: origin{passkey: true}, record: "session_record_binding_passkey_mfa_v1", predecessor: "continuations_origin_purpose_passkey_v1", purposes: []string{"identity.passkey.signin-verify"}},
		"trusted-device":      {origin: origin{verification: true, username: true, phone: true}, record: "session_record_binding_trusted_device_v1", predecessor: "continuations_origin_purpose_phone_v1", purposes: []string{"identity.email.verification-signin", "identity.username.signin", "identity.phone.password-signin"}},
		"every-origin":        {origin: origin{verification: true, username: true, phone: true, passkey: true}, record: "session_record_binding_passkey_mfa_v1", predecessor: "continuations_origin_purpose_passkey_v1", purposes: []string{"identity.email.verification-signin", "identity.username.signin", "identity.phone.password-signin", "identity.passkey.signin-verify"}},
	} {
		t.Run(name, func(t *testing.T) {
			catalog := []migrationHistory{{namespace: "identity_mfa", history: factors}}
			if profile.verification {
				catalog = append(catalog, migrationHistory{namespace: "identity_verification_mfa", history: load(mfapg.VerificationContinuationMigrationSource{Version: 1})})
			}
			if profile.username {
				catalog = append(catalog, migrationHistory{namespace: "identity_username_mfa_continuation", history: last(load(mfapg.UsernameContinuationMigrationSource{Version: 1, VerificationSignin: profile.verification}))})
			}
			if profile.phone {
				catalog = append(catalog, migrationHistory{namespace: "identity_phone_mfa_continuation", history: last(load(mfapg.PhoneContinuationMigrationSource{Base: fixedMigrationSource(factors), Version: 25, UsernameSignin: profile.username, VerificationSignin: profile.verification}))})
			}
			if profile.passkey {
				catalog = append(catalog, migrationHistory{namespace: "identity_passkey_mfa", history: last(load(mfapg.PasskeyContinuationMigrationSource{Base: fixedMigrationSource(factors), Version: 31, PasswordSignin: true, VerificationSignin: profile.verification, UsernameSignin: profile.username, PhoneSignin: profile.phone}))})
			}
			catalog = append(catalog, migrationHistory{namespace: "identity_session_record", guards: []migrationGuard{{version: 1, schema: "session_store", constraints: []string{"sessions." + profile.record}}}})
			f := &featureState{migrations: featureMigrationConfig{signinSchema: "session_store"}, phoneOTPSignin: &phoneOTPSigninState{owner: &otppg.PhoneSigninService{}, totp: &magicLinkTOTPService{}}}
			out, err := (StoreSet{state: &storeState{features: f}}).phoneOTPTOTPMigrationCatalog(ctx, catalog)
			if err != nil {
				t.Fatal("phone OTP TOTP rejected a valid origin combination", err)
			}
			var expand, records string
			for _, h := range out {
				switch h.namespace {
				case "identity_phone_otp_mfa_continuation":
					if len(h.history) != 2 || h.history[0].Version() != 300 || h.history[1].Version() != 301 {
						t.Fatal("phone OTP continuation suffix lost its own allocations")
					}
					expand = h.history[0].UpSQL()
				case "identity_phone_otp_mfa_session":
					records = h.history[0].UpSQL()
				}
			}
			if !strings.Contains(expand, "DROP CONSTRAINT "+profile.predecessor+",") || !strings.Contains(expand, "'identity.phone.signin'") || !strings.Contains(expand, "'identity.magic-link.consume'") || !strings.Contains(expand, "'identity.password.signin'") {
				t.Fatal("phone OTP continuation names the wrong installed origin CHECK", expand)
			}
			for _, purpose := range profile.purposes {
				if !strings.Contains(expand, "'"+purpose+"'") {
					t.Fatal("phone OTP continuation dropped an installed origin purpose", purpose)
				}
			}
			if !strings.Contains(records, profile.record) {
				t.Fatal("phone OTP record suffix does not follow the installed record CHECK", profile.record)
			}
		})
	}
}

func TestPhoneOTPTOTPRejectsUnknownOriginLedgerStep(t *testing.T) {
	ctx := t.Context()
	factors, err := (mfapg.PasswordContinuationMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 7}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := migrations.NewMigration(2, "identity_mfa_unknown_origin", migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	catalog := []migrationHistory{{namespace: "identity_mfa", history: factors}, {namespace: "identity_username_mfa_continuation", history: []migrations.Migration{unknown}}, {namespace: "identity_session_record", guards: []migrationGuard{{version: 1, schema: "session_store", constraints: []string{"sessions.session_record_binding_v7"}}}}}
	f := &featureState{migrations: featureMigrationConfig{signinSchema: "session_store"}, phoneOTPSignin: &phoneOTPSigninState{owner: &otppg.PhoneSigninService{}, totp: &magicLinkTOTPService{}}}
	if out, err := (StoreSet{state: &storeState{features: f}}).phoneOTPTOTPMigrationCatalog(ctx, catalog); err == nil || out != nil {
		t.Fatal("phone OTP TOTP ignored an unknown step in an origin ledger")
	}
}

package reference

import (
	"bytes"
	"testing"
	"time"

	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func TestPasswordResetCaptchaSharesReplayAuthorityWithSignup(t *testing.T) {
	base, _ := routerPolicy(t)
	policy, err := base.WithPasswordSignupCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	policy, err = policy.WithPasswordResetRequestCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	evidenceKey, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	signup := PasswordSignupCaptchaConfiguration{
		ConfigurationID: "signup", Schema: "captcha_store", CurrentEnvelopeKey: "fixture",
		EnvelopeKeys: map[string][]byte{"fixture": bytes.Repeat([]byte{4}, 32)},
		Replay: risk.CaptchaReplayPolicyConfig{
			Provider: "hcaptcha", Site: "selected-site", APIProfile: "siteverify/publisher_pro", ConfigurationVersion: "profile-v1",
			MaxTokenBytes: 1024, Keys: []risk.CaptchaReplayKey{replayKey},
		},
		Issuer: risk.CaptchaEvidenceIssuerConfig{
			API: "siteverify", Version: "2026-08-11", Tier: "publisher_pro", Hostnames: []string{"auth.example.invalid"},
			Capabilities: risk.CaptchaCapabilities{Hostname: true, ChallengeTime: true}, Lifetime: time.Minute,
			ChallengeMaxAge: time.Minute, Timeout: time.Second, Keys: []risk.EvidenceKey{evidenceKey},
		},
	}
	reset := PasswordResetCaptchaConfiguration(signup)
	reset.ConfigurationID = "reset"
	if selected, err := reset.compose(policy, &signup); err != nil || selected.Repository == nil {
		t.Fatal("same replay custody could not serve two selected operations", err)
	}
	foreignKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*PasswordResetCaptchaConfiguration){
		"distinct schema": func(c *PasswordResetCaptchaConfiguration) { c.Schema = "reset_captcha" },
		"distinct replay": func(c *PasswordResetCaptchaConfiguration) { c.Replay.ConfigurationVersion = "profile-v2" },
		"replaced key":    func(c *PasswordResetCaptchaConfiguration) { c.Replay.Keys = []risk.CaptchaReplayKey{foreignKey} },
		"distinct envelope": func(c *PasswordResetCaptchaConfiguration) {
			c.EnvelopeKeys = map[string][]byte{"fixture": bytes.Repeat([]byte{6}, 32)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := reset
			change(&candidate)
			if selected, err := candidate.compose(policy, &signup); err == nil || selected.Repository != nil {
				t.Fatal("conflicting shared CAPTCHA custody was accepted")
			}
		})
	}
}

func TestPasswordResetCaptchaNativeSelection(t *testing.T) {
	if stores, err := ComposeStoresWithPasswordResetCaptcha(StoreConfiguration{}, ReferenceDependencies{}, PasswordResetCaptchaConfiguration{}); err == nil || stores.state != nil {
		t.Fatal("CAPTCHA enabled a missing native reset owner")
	}
	state := &storeState{features: &featureState{composed: true, reset: &passwordpg.ResetService{}}}
	features := FeatureSet{state: state}
	if owner, err := features.PasswordResetWithCaptcha(); err == nil || owner != nil {
		t.Fatal("classic profile exposed the selected native request port")
	}
	state.features.resetCaptcha = true
	if owner, err := features.PasswordResetWithCaptcha(); err != nil || owner == nil {
		t.Fatal("selected native request port missing", err)
	}
}

func TestPasswordResetCaptchaInstallsExistingHistoryWithoutSignup(t *testing.T) {
	state := &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{
		migrations: featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", captchaSchema: "reset_captcha", global: "deployment"},
	}}
	stores := StoreSet{state: state}
	resetOnly, err := stores.migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state.features.passwordSignup = &passwordpg.SignupService{}
	withSignup, err := stores.migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	findCaptcha := func(catalog []migrationHistory) (migrationHistory, int) {
		var found migrationHistory
		count := 0
		for _, history := range catalog {
			if history.namespace == "identity_signup_captcha" {
				found = history
				count++
			}
		}
		return found, count
	}
	reset, count := findCaptcha(resetOnly)
	shared, sharedCount := findCaptcha(withSignup)
	if count != 1 || sharedCount != 1 || len(reset.history) != 4 || len(shared.history) != len(reset.history) {
		t.Fatal("reset-only and combined CAPTCHA require one complete installable history each", count, sharedCount)
	}
	for i, migration := range reset.history {
		want := shared.history[i]
		if migration.Version() != want.Version() || migration.Checksum() != want.Checksum() {
			t.Fatal("co-selecting signup changed installed CAPTCHA migration", migration.Version())
		}
	}
}

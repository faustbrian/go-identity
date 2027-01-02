package risk

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// secretUnobserved is an Observe callback for rows that never verify.
func secretUnobserved(_ CaptchaSecretVerifierProfile) func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
	return func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
		return CaptchaObservation{}, errors.New("not observed")
	}
}

// Each provider profile admits only its documented API, agent, response,
// site, action, concurrency and hostname bounds; one field outside them
// refuses the whole profile.
func TestCaptchaSecretVerifierProfileRefusesEachOutOfBoundField(t *testing.T) {
	now := testContext().Now
	_, recaptcha := secretVerifierFixture(t, &now, captchaExecutor{resolve: captchaMissing})
	_, turnstile := turnstileSecretFixture(t)
	for name, p := range map[string]CaptchaSecretVerifierProfile{"recaptcha": recaptcha, "turnstile": turnstile} {
		if !p.valid() {
			t.Fatal("fixture: the", name, "profile is not valid")
		}
	}
	rows := []struct {
		name string
		base CaptchaSecretVerifierProfile
		edit func(*CaptchaSecretVerifierProfile)
	}{
		{"recaptcha endpoint", recaptcha, func(p *CaptchaSecretVerifierProfile) { p.Endpoint = "https://example.com/siteverify" }},
		{"unknown provider", recaptcha, func(p *CaptchaSecretVerifierProfile) { p.Provider = "other" }},
		{"empty user agent", recaptcha, func(p *CaptchaSecretVerifierProfile) { p.UserAgent = "" }},
		{"control user agent", recaptcha, func(p *CaptchaSecretVerifierProfile) { p.UserAgent = "agent\x01" }},
		{"small response bound", recaptcha, func(p *CaptchaSecretVerifierProfile) { p.ResponseBytes = 1023 }},
		{"no hostname", recaptcha, func(p *CaptchaSecretVerifierProfile) { p.Hostnames = nil }},
		{"oversized action", recaptcha, func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = strings.Repeat("a", 65) }},
		{"no concurrency", recaptcha, func(p *CaptchaSecretVerifierProfile) { p.MaxConcurrent = 0 }},
		{"recaptcha action alphabet", recaptcha, func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = "account-signup" }},
		{"oversized turnstile action", turnstile, func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = strings.Repeat("a", 33) }},
	}
	for _, row := range rows {
		p := row.base
		p.Hostnames = append([]string(nil), p.Hostnames...)
		row.edit(&p)
		if p.valid() {
			t.Error("profile with", row.name, "accepted")
		}
	}
}

// A credential secret must be printable non-space ASCII, and an owner binds
// only when it is non-nil and returns credential custody under this key.
func TestCaptchaSecretVerifierBindsOnlyAGenuineOwner(t *testing.T) {
	now := testContext().Now
	c, profile := secretVerifierFixture(t, &now, captchaExecutor{resolve: captchaMissing})
	key := c.Keys[0]
	if _, err := key.NewCaptchaProviderCredential(profile, []byte("secret with space")); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("a secret with a space was accepted", err)
	}
	if _, err := key.BindCaptchaSecretVerifier(nil); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("a nil owner bound", err)
	}
	if _, err := key.BindCaptchaSecretVerifier((*secretFixtureOwner)(nil)); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("a typed nil owner bound", err)
	}
	invalid := profile
	invalid.Endpoint = "https://example.com/siteverify"
	if _, err := key.BindCaptchaSecretVerifier(&secretFixtureOwner{invalid, []byte("synthetic-secret"), secretUnobserved(invalid)}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("an owner without credential custody bound", err)
	}
}

// A bound verifier matches only configuration with its own key, provider
// binding and timing bounds; the zero verifier matches nothing and detaches
// to itself.
func TestCaptchaSecretVerifierMatchesOnlyItsOwnConfiguration(t *testing.T) {
	now := testContext().Now
	c, profile := secretVerifierFixture(t, &now, captchaExecutor{resolve: captchaMissing})
	verifier, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{profile, []byte("synthetic-secret"), secretUnobserved(profile)})
	if err != nil {
		t.Fatal(err)
	}
	if !verifier.matches(c, true) {
		t.Fatal("fixture: the verifier does not match its own configuration")
	}
	if (CaptchaSecretVerifier{}).matches(c, true) || (CaptchaSecretVerifier{}).detached().state != nil {
		t.Fatal("the zero verifier matched or detached into state")
	}
	other, err := NewEvidenceKey(2, []byte(strings.Repeat("c", 32)), []byte(strings.Repeat("d", 32)))
	if err != nil {
		t.Fatal(err)
	}
	foreignKey := c
	foreignKey.Keys = []EvidenceKey{other}
	slower := c
	slower.Timeout = c.Timeout + time.Second
	for name, config := range map[string]CaptchaEvidenceIssuerConfig{"another key": foreignKey, "another timeout": slower} {
		if verifier.matches(config, true) {
			t.Error("the verifier matched configuration with", name)
		}
	}
}

// Secret rotation keeps the replay keys and every verifier field; an
// ordinary configuration successor keeps the credential, and two unbound
// custodies need none.
func TestCaptchaSecretSuccessorsKeepWhatTheyMust(t *testing.T) {
	now := testContext().Now
	c, profile := secretVerifierFixture(t, &now, captchaExecutor{resolve: captchaMissing})
	bind := func(secret string) CaptchaSecretVerifier {
		v, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{profile, []byte(secret), secretUnobserved(profile)})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	custody := func(config CaptchaEvidenceIssuerConfig) CaptchaEvidenceCustody {
		got, err := NewCaptchaEvidenceCustody(config)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	oldConfig := c
	oldConfig.SecretVerifier = bind("synthetic-old-secret")
	old := custody(oldConfig)
	if err := (CaptchaEvidenceCustody{}).ValidateProviderSecretRotation(old); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("rotation from zero custody accepted", err)
	}
	rekeyed := oldConfig
	rekeyed.SecretVerifier = bind("synthetic-next-secret")
	rc := c.Replay.state.config
	replayKey, err := NewCaptchaReplayKey(2, []byte(strings.Repeat("r", 32)))
	if err != nil {
		t.Fatal(err)
	}
	rc.Keys = []CaptchaReplayKey{replayKey}
	rekeyed.Replay, err = NewCaptchaReplayPolicy(rc)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.ValidateProviderSecretRotation(custody(rekeyed)); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("rotation that also changed the replay keys accepted", err)
	}
	rescored := oldConfig
	rescored.SecretVerifier = bind("synthetic-next-secret")
	threshold := 0.7
	rescored.ScoreThreshold = &threshold
	if err := old.ValidateProviderSecretRotation(custody(rescored)); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("rotation that also changed the score policy accepted", err)
	}
	unbound := c
	unbound.Verify = secretUnobserved(profile)
	plain := custody(unbound)
	if err := (CaptchaEvidenceCustody{}).ValidateSecretConfigurationSuccessor(plain); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("successor of zero custody accepted", err)
	}
	if err := plain.ValidateSecretConfigurationSuccessor(plain); err != nil {
		t.Fatal("two unbound custodies were refused", err)
	}
	if err := plain.ValidateSecretConfigurationSuccessor(old); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("a successor that adds a credential accepted", err)
	}
	if err := old.ValidateSecretConfigurationSuccessor(old); err != nil {
		t.Fatal("the same credential was refused as a successor", err)
	}
}

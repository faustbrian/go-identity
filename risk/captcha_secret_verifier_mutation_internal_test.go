package risk

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// secretProfiles returns one valid profile per closed provider.
func secretProfiles(t *testing.T) map[string]CaptchaSecretVerifierProfile {
	t.Helper()
	now := testContext().Now
	_, recaptcha := secretVerifierFixture(t, &now, captchaExecutor{resolve: captchaMissing})
	_, turnstile := turnstileSecretFixture(t)
	_, hcaptcha := hcaptchaSecretFixture(t)
	_, captchafox := captchafoxSecretFixture(t)
	profiles := map[string]CaptchaSecretVerifierProfile{"recaptcha": recaptcha, "turnstile": turnstile, "hcaptcha": hcaptcha, "captchafox": captchafox}
	for name, p := range profiles {
		if !p.valid() {
			t.Fatal("fixture: the", name, "profile is not valid")
		}
	}
	return profiles
}

// Each provider's fixed API, version and tier is checked term by term: one
// wrong value alone refuses the profile.
func TestCaptchaSecretProfileRefusesEachFixedProviderField(t *testing.T) {
	profiles := secretProfiles(t)
	rows := []struct {
		provider, name string
		edit           func(*CaptchaSecretVerifierProfile)
	}{
		{"recaptcha", "api", func(p *CaptchaSecretVerifierProfile) { p.API = "siteverify" }},
		{"recaptcha", "version", func(p *CaptchaSecretVerifierProfile) { p.Version = "v2" }},
		{"recaptcha", "tier", func(p *CaptchaSecretVerifierProfile) { p.Tier = "enterprise" }},
		{"recaptcha", "api profile", func(p *CaptchaSecretVerifierProfile) { p.APIProfile = "classic_siteverify/v2" }},
		{"turnstile", "api", func(p *CaptchaSecretVerifierProfile) { p.API = "classic_siteverify" }},
		{"hcaptcha", "api", func(p *CaptchaSecretVerifierProfile) { p.API = "classic_siteverify" }},
		{"captchafox", "api", func(p *CaptchaSecretVerifierProfile) { p.API = "classic_siteverify" }},
	}
	for _, row := range rows {
		p := profiles[row.provider]
		p.Hostnames = append([]string(nil), p.Hostnames...)
		row.edit(&p)
		if p.valid() {
			t.Error(row.provider, "profile with a wrong", row.name, "alone was valid")
		}
	}
}

// Every numeric and length bound is inclusive at its limit and exclusive one
// step beyond it.
func TestCaptchaSecretProfileBoundsAreExact(t *testing.T) {
	profiles := secretProfiles(t)
	type row struct {
		provider, name string
		edit           func(*CaptchaSecretVerifierProfile)
		valid          bool
	}
	hosts := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "h" + strings.Repeat("a", i%50) + string(rune('a'+i%26)) + ".example"
		}
		return out
	}
	rows := []row{
		{"recaptcha", "challenge age at 2m", func(p *CaptchaSecretVerifierProfile) { p.ChallengeMaxAge = 2 * time.Minute }, true},
		{"recaptcha", "challenge age past 2m", func(p *CaptchaSecretVerifierProfile) { p.ChallengeMaxAge = 2*time.Minute + 1 }, false},
		{"turnstile", "one-byte action", func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = "a" }, true},
		{"turnstile", "empty action", func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = "" }, false},
		{"turnstile", "32-byte action", func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = strings.Repeat("a", 32) }, true},
		{"turnstile", "255-byte cdata", func(p *CaptchaSecretVerifierProfile) {
			p.ExpectedCData = CaptchaString{Available: true, Value: strings.Repeat("c", 255)}
		}, true},
		{"turnstile", "256-byte cdata", func(p *CaptchaSecretVerifierProfile) {
			p.ExpectedCData = CaptchaString{Available: true, Value: strings.Repeat("c", 256)}
		}, false},
		{"recaptcha", "response at 1024", func(p *CaptchaSecretVerifierProfile) { p.ResponseBytes = 1024 }, true},
		{"recaptcha", "response at 64KiB", func(p *CaptchaSecretVerifierProfile) { p.ResponseBytes = 64 << 10 }, true},
		{"recaptcha", "response past 64KiB", func(p *CaptchaSecretVerifierProfile) { p.ResponseBytes = 64<<10 + 1 }, false},
		{"recaptcha", "bad site alone", func(p *CaptchaSecretVerifierProfile) { p.Site = "" }, false},
		{"recaptcha", "bad configuration version alone", func(p *CaptchaSecretVerifierProfile) { p.ConfigurationVersion = "bad version" }, false},
		{"recaptcha", "64-byte configuration version", func(p *CaptchaSecretVerifierProfile) { p.ConfigurationVersion = strings.Repeat("v", 64) }, true},
		{"recaptcha", "65-byte configuration version", func(p *CaptchaSecretVerifierProfile) { p.ConfigurationVersion = strings.Repeat("v", 65) }, false},
		{"recaptcha", "32 hostnames", func(p *CaptchaSecretVerifierProfile) { p.Hostnames = hosts(32) }, true},
		{"recaptcha", "33 hostnames", func(p *CaptchaSecretVerifierProfile) { p.Hostnames = hosts(33) }, false},
		{"recaptcha", "one token byte", func(p *CaptchaSecretVerifierProfile) { p.MaxTokenBytes = 1 }, true},
		{"recaptcha", "no token bytes alone", func(p *CaptchaSecretVerifierProfile) { p.MaxTokenBytes = 0 }, false},
		{"recaptcha", "8192 token bytes", func(p *CaptchaSecretVerifierProfile) { p.MaxTokenBytes = 8192 }, true},
		{"recaptcha", "one concurrent", func(p *CaptchaSecretVerifierProfile) { p.MaxConcurrent = 1 }, true},
		{"recaptcha", "256 concurrent", func(p *CaptchaSecretVerifierProfile) { p.MaxConcurrent = 256 }, true},
		{"recaptcha", "lifetime at 1s", func(p *CaptchaSecretVerifierProfile) { p.Lifetime = time.Second }, true},
		{"recaptcha", "lifetime below 1s alone", func(p *CaptchaSecretVerifierProfile) { p.Lifetime = time.Second - 1 }, false},
		{"recaptcha", "lifetime at 2m", func(p *CaptchaSecretVerifierProfile) { p.Lifetime = 2 * time.Minute }, true},
		{"recaptcha", "lifetime past 2m alone", func(p *CaptchaSecretVerifierProfile) { p.Lifetime = 2*time.Minute + 1 }, false},
		{"recaptcha", "challenge age at 1s", func(p *CaptchaSecretVerifierProfile) { p.ChallengeMaxAge = time.Second }, true},
		{"recaptcha", "timeout at 15s", func(p *CaptchaSecretVerifierProfile) { p.Timeout = 15 * time.Second }, true},
		{"recaptcha", "one-byte agent", func(p *CaptchaSecretVerifierProfile) { p.UserAgent = "a" }, true},
		{"recaptcha", "256-byte agent", func(p *CaptchaSecretVerifierProfile) { p.UserAgent = strings.Repeat("a", 256) }, true},
		{"recaptcha", "257-byte agent", func(p *CaptchaSecretVerifierProfile) { p.UserAgent = strings.Repeat("a", 257) }, false},
		{"recaptcha", "agent edge bytes", func(p *CaptchaSecretVerifierProfile) { p.UserAgent = " agent~" }, true},
		{"recaptcha", "agent DEL byte", func(p *CaptchaSecretVerifierProfile) { p.UserAgent = "agent\x7f" }, false},
	}
	for _, r := range rows {
		p := profiles[r.provider]
		p.Hostnames = append([]string(nil), p.Hostnames...)
		r.edit(&p)
		if p.valid() != r.valid {
			t.Errorf("%s profile with %s: valid() = %v, want %v", r.provider, r.name, !r.valid, r.valid)
		}
	}
}

// The reCAPTCHA action alphabet and the Turnstile widget alphabet admit their
// edge characters and refuse the ones just outside each range.
func TestCaptchaSecretProfileActionAlphabets(t *testing.T) {
	profiles := secretProfiles(t)
	recaptcha := profiles["recaptcha"]
	recaptcha.ExpectedAction = "azAZ09/_"
	if !recaptcha.valid() {
		t.Fatal("a reCAPTCHA action of edge characters was refused")
	}
	for _, c := range []string{"`", "{", "@", "[", ":", "-"} {
		bad := profiles["recaptcha"]
		bad.ExpectedAction = "a" + c
		if bad.valid() {
			t.Errorf("reCAPTCHA action with %q was valid", c)
		}
	}
	if !secretVerifierWidgetData("azAZ09_-", 32) || !secretVerifierWidgetData(strings.Repeat("a", 32), 32) {
		t.Fatal("widget data of edge characters or at its limit was refused")
	}
	for _, c := range []string{"`", "{", "@", "[", ":", "/"} {
		if secretVerifierWidgetData("a"+c, 32) {
			t.Errorf("widget data with %q was accepted", c)
		}
	}
}

// A provider credential needs every part of a complete key and a secret of
// 1 to 4096 printable non-space bytes.
func TestCaptchaProviderCredentialKeyAndSecretBounds(t *testing.T) {
	profile := secretProfiles(t)["recaptcha"]
	key := EvidenceKey{version: 1, signing: [32]byte{1}, digest: [32]byte{2}}
	for name, k := range map[string]EvidenceKey{
		"zero signing alone": {version: 1, digest: [32]byte{2}},
		"zero digest alone":  {version: 1, signing: [32]byte{1}},
	} {
		if _, err := k.NewCaptchaProviderCredential(profile, []byte("secret")); !errors.Is(err, ErrInvalidPolicy) {
			t.Error("credential under a key with", name, "was accepted", err)
		}
	}
	for name, secret := range map[string][]byte{
		"one byte":   []byte("x"),
		"4096 bytes": []byte(strings.Repeat("x", 4096)),
		"edge bytes": []byte("!~"),
	} {
		if c, err := key.NewCaptchaProviderCredential(profile, secret); err != nil || c.state == nil {
			t.Error("a secret of", name, "was refused", err)
		}
	}
	for name, secret := range map[string][]byte{
		"empty":      nil,
		"4097 bytes": []byte(strings.Repeat("x", 4097)),
		"DEL byte":   []byte("x\x7f"),
	} {
		if c, err := key.NewCaptchaProviderCredential(profile, secret); c.state != nil || !errors.Is(err, ErrInvalidPolicy) {
			t.Error("a secret of", name, "was accepted", err)
		}
	}
}

type mapSecretOwner map[string]int

func (mapSecretOwner) CaptchaSecretCredential(EvidenceKey) (CaptchaProviderCredential, error) {
	return CaptchaProviderCredential{}, errors.New("not reached")
}
func (mapSecretOwner) Observe(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
	return CaptchaObservation{}, nil
}

type sliceSecretOwner []int

func (sliceSecretOwner) CaptchaSecretCredential(EvidenceKey) (CaptchaProviderCredential, error) {
	return CaptchaProviderCredential{}, errors.New("not reached")
}
func (sliceSecretOwner) Observe(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
	return CaptchaObservation{}, nil
}

type funcSecretOwner func()

func (funcSecretOwner) CaptchaSecretCredential(EvidenceKey) (CaptchaProviderCredential, error) {
	return CaptchaProviderCredential{}, errors.New("not reached")
}
func (funcSecretOwner) Observe(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
	return CaptchaObservation{}, nil
}

type chanSecretOwner chan int

func (chanSecretOwner) CaptchaSecretCredential(EvidenceKey) (CaptchaProviderCredential, error) {
	return CaptchaProviderCredential{}, errors.New("not reached")
}
func (chanSecretOwner) Observe(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
	return CaptchaObservation{}, nil
}

// emptyCredentialOwner answers with no credential custody and no error.
type emptyCredentialOwner struct{}

func (emptyCredentialOwner) CaptchaSecretCredential(EvidenceKey) (CaptchaProviderCredential, error) {
	return CaptchaProviderCredential{}, nil
}
func (emptyCredentialOwner) Observe(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
	return CaptchaObservation{}, nil
}

// Binding refuses a typed nil of every nilable owner kind, an owner that
// returns no custody without an error, and custody under another key.
func TestCaptchaSecretVerifierRefusesNilKindsAndForeignCustody(t *testing.T) {
	now := testContext().Now
	c, profile := secretVerifierFixture(t, &now, captchaExecutor{resolve: captchaMissing})
	key := c.Keys[0]
	for name, owner := range map[string]CaptchaSecretVerifierOwner{
		"map": mapSecretOwner(nil), "slice": sliceSecretOwner(nil), "func": funcSecretOwner(nil), "chan": chanSecretOwner(nil),
	} {
		if v, err := key.BindCaptchaSecretVerifier(owner); v.state != nil || !errors.Is(err, ErrInvalidPolicy) {
			t.Error("a typed nil", name, "owner bound", err)
		}
	}
	if v, err := key.BindCaptchaSecretVerifier(emptyCredentialOwner{}); v.state != nil || !errors.Is(err, ErrInvalidPolicy) {
		t.Error("an owner without custody bound", err)
	}
	other := EvidenceKey{version: 2, signing: [32]byte{9}, digest: [32]byte{8}}
	foreign := &secretFixtureOwner{profile: profile, secret: []byte("synthetic-secret")}
	foreignOwner := foreignKeyOwner{owner: foreign, key: other}
	if v, err := key.BindCaptchaSecretVerifier(foreignOwner); v.state != nil || !errors.Is(err, ErrInvalidPolicy) {
		t.Error("custody under another key bound", err)
	}
}

// foreignKeyOwner mints its credential under its own key, whatever key the
// caller binds with.
type foreignKeyOwner struct {
	owner *secretFixtureOwner
	key   EvidenceKey
}

func (o foreignKeyOwner) CaptchaSecretCredential(EvidenceKey) (CaptchaProviderCredential, error) {
	return o.key.NewCaptchaProviderCredential(o.owner.profile, o.owner.secret)
}
func (o foreignKeyOwner) Observe(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
	return CaptchaObservation{}, nil
}

// A bound verifier matches configuration only when each provider setting and
// timing bound agrees; one differing setting alone refuses the match.
func TestCaptchaSecretVerifierMatchRefusesEachSetting(t *testing.T) {
	now := testContext().Now
	c, profile := secretVerifierFixture(t, &now, captchaExecutor{resolve: captchaMissing})
	verifier, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{profile, []byte("synthetic-secret"), secretUnobserved(profile)})
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]func(*CaptchaEvidenceIssuerConfig){
		"version":           func(x *CaptchaEvidenceIssuerConfig) { x.Version = "v2" },
		"tier":              func(x *CaptchaEvidenceIssuerConfig) { x.Tier = "enterprise" },
		"hostnames":         func(x *CaptchaEvidenceIssuerConfig) { x.Hostnames = []string{"other.example"} },
		"origins":           func(x *CaptchaEvidenceIssuerConfig) { x.Origins = []string{"https://example.com"} },
		"action":            func(x *CaptchaEvidenceIssuerConfig) { x.ExpectedAction = "other" },
		"lifetime":          func(x *CaptchaEvidenceIssuerConfig) { x.Lifetime = c.Lifetime + time.Second },
		"challenge max age": func(x *CaptchaEvidenceIssuerConfig) { x.ChallengeMaxAge = c.ChallengeMaxAge + time.Second },
	}
	for name, edit := range rows {
		x := c
		edit(&x)
		if verifier.matches(x, true) {
			t.Error("the verifier matched configuration with another", name)
		}
	}
	replay := c.Replay.state.config
	replay.MaxTokenBytes--
	x := c
	if x.Replay, err = NewCaptchaReplayPolicy(replay); err != nil {
		t.Fatal(err)
	}
	if verifier.matches(x, true) {
		t.Error("the verifier matched configuration with another token bound")
	}
}

// Rotation refuses each changed credential or replay setting on its own,
// even in custody built around the constructor, so the check holds without
// relying on how custody was made.
func TestProviderSecretRotationRefusesEachTermAlone(t *testing.T) {
	c, p := turnstileSecretFixture(t)
	bind := func(secret string) CaptchaSecretVerifier {
		bound, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{p, []byte(secret), func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
			return CaptchaObservation{}, ErrEvidenceUnavailable
		}})
		if err != nil {
			t.Fatal(err)
		}
		return bound
	}
	c.SecretVerifier = bind("synthetic-old-turnstile-secret")
	current, err := NewCaptchaEvidenceCustody(c)
	if err != nil {
		t.Fatal(err)
	}
	nextConfig := c
	nextConfig.SecretVerifier = bind("synthetic-next-turnstile-secret")
	next, err := NewCaptchaEvidenceCustody(nextConfig)
	if err != nil || current.ValidateProviderSecretRotation(next) != nil {
		t.Fatal("fixture: the credential successor was refused", err)
	}
	forge := func(base CaptchaEvidenceCustody, edit func(*captchaEvidenceIssuerState)) CaptchaEvidenceCustody {
		s := *base.state
		edit(&s)
		return CaptchaEvidenceCustody{state: &s}
	}
	credential := func(edit func(*CaptchaProviderCredential)) func(*captchaEvidenceIssuerState) {
		return func(s *captchaEvidenceIssuerState) {
			v := *s.config.SecretVerifier.state
			edit(&v.credential)
			s.config.SecretVerifier = CaptchaSecretVerifier{state: &v}
		}
	}
	replay := func(edit func(*CaptchaReplayPolicyConfig)) func(*captchaEvidenceIssuerState) {
		return func(s *captchaEvidenceIssuerState) {
			r := s.config.Replay.state.config
			edit(&r)
			s.config.Replay = CaptchaReplayPolicy{state: &captchaReplayPolicyState{config: r}}
		}
	}
	otherKey, err := NewEvidenceKey(9, []byte(strings.Repeat("k", 32)), []byte(strings.Repeat("d", 32)))
	if err != nil {
		t.Fatal(err)
	}
	unbound := credential(func(c *CaptchaProviderCredential) { c.state = nil })
	for name, row := range map[string]struct{ from, to CaptchaEvidenceCustody }{
		"unbound current credential": {forge(current, unbound), next},
		"unbound next credential":    {current, forge(next, unbound)},
		"credential under another key": {current, forge(next, credential(func(c *CaptchaProviderCredential) {
			s := *c.state
			s.key = otherKey
			c.state = &s
		}))},
		"replay provider":              {current, forge(next, replay(func(r *CaptchaReplayPolicyConfig) { r.Provider = "hcaptcha" }))},
		"replay site":                  {current, forge(next, replay(func(r *CaptchaReplayPolicyConfig) { r.Site = "other-site" }))},
		"replay API profile":           {current, forge(next, replay(func(r *CaptchaReplayPolicyConfig) { r.APIProfile = "other/v1" }))},
		"replay configuration version": {current, forge(next, replay(func(r *CaptchaReplayPolicyConfig) { r.ConfigurationVersion = "other" }))},
	} {
		if err := row.from.ValidateProviderSecretRotation(row.to); !errors.Is(err, ErrInvalidPolicy) {
			t.Error("a rotation with", name, "was accepted", err)
		}
	}
}

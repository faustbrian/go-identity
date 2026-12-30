package postgres

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// NewRepository accepts each configuration at its limit and refuses each
// dependency that is missing on its own.
func TestNewRepositoryConfigurationEdges(t *testing.T) {
	evidence := make([]risk.EvidenceKey, 16)
	for i := range evidence {
		key, err := risk.NewEvidenceKey(uint32(i+1), bytes.Repeat([]byte{byte(2*i + 1)}, 32), bytes.Repeat([]byte{byte(2*i + 2)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		evidence[i] = key
	}
	_, key, profile := captchaConfiguredFixture(t, captchaFlowFixture(), time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC))
	custody, err := risk.NewCaptchaEvidenceCustody(profile)
	if err != nil {
		t.Fatal(err)
	}
	captcha := func() Config {
		return Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}}
	}
	for name, tc := range map[string]struct {
		config func() Config
		ok     bool
	}{
		"retained counter key versions with counters": {func() Config { c := protectedConfig(t); c.RetainCounterKeyVersions = true; return c }, true},
		"sixteen evidence keys":                       {func() Config { c := protectedConfig(t); c.EvidenceKeys = evidence; return c }, true},
		"retained captcha originals with one custody": {func() Config { c := captcha(); c.RetainCaptchaOriginal = true; return c }, true},
		"retained captcha originals with no custody": {func() Config {
			c := captcha()
			c.CaptchaCustody, c.RetainCaptchaOriginal = nil, true
			return c
		}, false},
		"lockout mutations without enforced lockouts": {func() Config { c := lockoutMutationConfig(t); c.EnforceLockouts = false; return c }, false},
		// Custodies are counted, not deduplicated, so copies reach the bound.
		"thirty-two captcha custodies":   {func() Config { c := captcha(); c.CaptchaCustody = slices.Repeat(c.CaptchaCustody, 32); return c }, true},
		"thirty-three captcha custodies": {func() Config { c := captcha(); c.CaptchaCustody = slices.Repeat(c.CaptchaCustody, 33); return c }, false},
	} {
		_, err := NewRepository(tc.config())
		if tc.ok != (err == nil) || !tc.ok && !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("a repository configuration edge moved", name, err)
		}
	}
}

// A captcha site configuration change is accepted only beside exactly its
// current custody, without a site authority, in its own schema.
func TestNewRepositoryCaptchaConfigurationChangeEdges(t *testing.T) {
	change, key, old, next := configurationFixture(t)
	current, err := risk.NewCaptchaEvidenceCustody(old)
	if err != nil {
		t.Fatal(err)
	}
	following, err := risk.NewCaptchaEvidenceCustody(next)
	if err != nil {
		t.Fatal(err)
	}
	base := func() Config {
		return Config{Schema: change.site.config.Schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{current}, CaptchaSiteConfiguration: change}
	}
	for name, tc := range map[string]struct {
		config func() Config
		ok     bool
	}{
		"the change beside its current custody": {base, true},
		"a site authority beside the change":    {func() Config { c := base(); c.CaptchaSiteAuthority = change.site; return c }, false},
		"two custodies":                         {func() Config { c := base(); c.CaptchaCustody = append(c.CaptchaCustody, following); return c }, false},
		"another schema":                        {func() Config { c := base(); c.Schema = "risk_other"; return c }, false},
	} {
		_, err := NewRepository(tc.config())
		if tc.ok != (err == nil) || !tc.ok && !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("a captcha configuration change edge moved", name, err)
		}
	}
}

// A captcha secret rotation is accepted beside exactly one reviewed
// custody, and refused beside a site authority.
func TestNewRepositoryCaptchaSecretRotationEdges(t *testing.T) {
	site, key, _, currentConfig, nextConfig := secretNativeConfiguration(t)
	current, err := risk.NewCaptchaEvidenceCustody(currentConfig)
	if err != nil {
		t.Fatal(err)
	}
	next, err := risk.NewCaptchaEvidenceCustody(nextConfig)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := NewCaptchaSiteSecretRotation(CaptchaSiteSecretRotationConfig{Authority: site, Current: current, Next: next, EvidenceKeys: []risk.EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	base := func() Config {
		return Config{Schema: site.config.Schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{current}, CaptchaSiteSecretRotation: rotation}
	}
	for name, tc := range map[string]struct {
		config func() Config
		ok     bool
	}{
		"the rotation beside its current custody": {base, true},
		"a site authority beside the rotation":    {func() Config { c := base(); c.CaptchaSiteAuthority = site; return c }, false},
		"two custodies":                           {func() Config { c := base(); c.CaptchaCustody = append(c.CaptchaCustody, next); return c }, false},
		"another schema":                          {func() Config { c := base(); c.Schema = "risk_other"; return c }, false},
	} {
		_, err := NewRepository(tc.config())
		if tc.ok != (err == nil) || !tc.ok && !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("a captcha secret rotation edge moved", name, err)
		}
	}
}

package postgres

import (
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func TestConfiguredCaptchaSiteRequiresSelectedCustody(t *testing.T) {
	change, key, _, _ := configurationFixture(t)
	unselected, err := NewRepository(Config{Schema: change.site.config.Schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, repository := range []*Repository{unselected, {captchaConfiguration: change}, {captchaConfiguration: &CaptchaSiteConfigurationChange{}}} {
		if _, err := repository.configuredSiteArgs(risk.CaptchaReplayBinding{}); err == nil {
			t.Fatal("absent or incomplete managed custody resolved a configured site")
		}
		if err := repository.requireConfiguredCaptchaSite(t.Context(), kernel.Work{}, risk.CaptchaReplayBinding{}); err == nil {
			t.Fatal("absent or incomplete managed custody reached native site IO")
		}
	}
}

package postgres

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// reissueCaptcha issues the fixture flow again under cfg with its evidence
// keys replaced by key.
func reissueCaptcha(t *testing.T, cfg risk.CaptchaEvidenceIssuerConfig, key risk.EvidenceKey) risk.CaptchaEvidenceIssue {
	t.Helper()
	capture := &captchaCapture{}
	cfg.Keys, cfg.Executor = []risk.EvidenceKey{key}, capture
	issuer, err := risk.NewCaptchaEvidenceIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := risk.NewFlowContext(captchaFlowFixture())
	if err != nil {
		t.Fatal(err)
	}
	token := []byte("synthetic-provider-token")
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Flow: flow}, token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Issue(context.Background(), intent, token); err != nil || capture.issue.Prepared().Binding.KeyVersion == 0 {
		t.Fatal("the reissue produced no custody", err)
	}
	return capture.issue
}

// captchaCommandFor maps a captcha issue to its command.
func captchaCommandFor(t *testing.T, issue risk.CaptchaEvidenceIssue) identity.Command {
	t.Helper()
	command, err := MapCaptchaIssue(issue, captchaCommandBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	return command
}

// A captcha issue command restores at each count and version limit and
// is refused one past it, under another binding policy version or record,
// for another operation, and with a version or alias count that only
// truncation would make look valid.
func TestRestoreCaptchaCommandLimits(t *testing.T) {
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	issue, key, cfg := captchaConfiguredFixture(t, captchaFlowFixture(), now)
	command := captchaCommandFor(t, issue)
	restores := func(name string, c identity.Command, keys []risk.EvidenceKey, ok bool) {
		t.Helper()
		if _, err := restoreCaptchaCommand(c, keys, 3); ok != (err == nil) || err != nil && !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("restoring", name, err)
		}
	}
	restores("one key and one alias", command, []risk.EvidenceKey{key}, true)
	restores("16 keys", command, slices.Repeat([]risk.EvidenceKey{key}, 16), true)
	restores("17 keys", command, slices.Repeat([]risk.EvidenceKey{key}, 17), false)

	sixteen, _, _ := captchaConfiguredFixture(t, captchaFlowFixture(), now, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1)
	restores("16 aliases", captchaCommandFor(t, sixteen), []risk.EvidenceKey{key}, true)
	lastAlias, _, _ := captchaConfiguredFixture(t, captchaFlowFixture(), now, ^uint32(0))
	restores("alias version 2^32-1", captchaCommandFor(t, lastAlias), []risk.EvidenceKey{key}, true)
	lastKey, err := risk.NewEvidenceKey(^uint32(0), bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32))
	if err != nil {
		t.Fatal(err)
	}
	restores("key version 2^32-1", captchaCommandFor(t, reissueCaptcha(t, cfg, lastKey)), []risk.EvidenceKey{lastKey}, true)

	number := func(value uint64) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) { v.Uint64 = value }
	}
	restores("a truncated key version", withField(t, command, "captcha.key-version", number(1<<32+1)), []risk.EvidenceKey{key}, false)
	restores("a truncated alias version", withField(t, command, captchaAliasField(0, "version"), number(1<<32+1)), []risk.EvidenceKey{key}, false)
	restores("a wrapping alias count", withField(t, command, "captcha.alias-count", number(1<<63+1)), []risk.EvidenceKey{key}, false)

	binding := func(change func(*identity.FeatureCommandSpec)) identity.Command {
		s, _ := command.Feature()
		change(&s)
		out, err := identity.NewFeatureCommand(s)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	restores("another binding policy version", binding(func(s *identity.FeatureCommandSpec) { s.Binding.PolicyVersion++ }), []risk.EvidenceKey{key}, false)
	restores("another record", binding(func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "BgYGBgYGBgYGBgYGBgYGBg" }), []risk.EvidenceKey{key}, false)
	restores("another operation", binding(func(s *identity.FeatureCommandSpec) {
		s.Operation.SchemaID = "captcha-issue-other-v1"
		s.Binding.SchemaID = s.Operation.SchemaID
	}), []risk.EvidenceKey{key}, false)
}

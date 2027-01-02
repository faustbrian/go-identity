package risk

import (
	"errors"
	"strings"
	"testing"
)

// A flow context needs scope-shaped identifiers, a 43-character request
// fingerprint, and the participants its kind requires.
func TestFlowContextRefusesEachMalformedInput(t *testing.T) {
	rows := map[string]func(*FlowContextInput){
		"malformed transaction": func(f *FlowContextInput) { f.PreAuthTransaction = "bad transaction" },
		"short fingerprint":     func(f *FlowContextInput) { f.RequestFingerprint = f.RequestFingerprint[:42] },
		"authenticated without session": func(f *FlowContextInput) {
			f.Kind, f.Subject, f.AnonymousFlow, f.PreAuthTransaction = FlowAuthenticated, "subject", "", ""
		},
		"administrator without actor": func(f *FlowContextInput) {
			f.Kind, f.Subject, f.AnonymousFlow, f.PreAuthTransaction, f.Session = FlowAdministrator, "subject", "", "", "session"
		},
	}
	for name, edit := range rows {
		f := captchaFlowInput()
		edit(&f)
		if _, err := NewFlowContext(f); !errors.Is(err, ErrInvalidCaptchaReplay) {
			t.Error("flow with a", name, "accepted", err)
		}
	}
}

// Native restoration refuses a prepared issue whose signature fails, an
// alias fingerprint outside base64, a replay-key alias the restoring issuer
// no longer retains, and an operation its policy no longer guards by CAPTCHA.
func TestCaptchaNativeRestoreRefusals(t *testing.T) {
	issuer, _, issue, _ := committedCaptcha(t)
	prepared := issue.Prepared()
	forged := prepared
	forged.Signature[0] ^= 1
	if got, err := issuer.RestoreCaptchaIssue(forged); got.state != nil || !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("a prepared issue with a forged signature restored", err)
	}
	aliased := prepared
	aliased.Binding.Replay.Keys = append([]CaptchaReplayDigest(nil), prepared.Binding.Replay.Keys...)
	aliased.Binding.Replay.Keys[0].Fingerprint = strings.Repeat("!", 43)
	if _, ok := validatedPreparedCaptcha(aliased); ok {
		t.Fatal("an alias fingerprint outside base64 was valid")
	}
	now := testContext().Now
	config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing})
	rc := config.Replay.state.config
	replayKey, err := NewCaptchaReplayKey(2, []byte(strings.Repeat("r", 32)))
	if err != nil {
		t.Fatal(err)
	}
	rc.Keys = []CaptchaReplayKey{replayKey}
	config.Replay, err = NewCaptchaReplayPolicy(rc)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := rotated.RestoreCaptchaIssue(prepared); got.state != nil || !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("an issue referencing a dropped replay key restored", err)
	}
	pc := testPolicyConfig()
	for i := range pc.Profiles {
		pc.Profiles[i].RequiredSignals = []string{"status"}
	}
	unguarded, err := NewPolicy(pc)
	if err != nil {
		t.Fatal(err)
	}
	config = captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing})
	rc = config.Replay.state.config
	rc.Policy = unguarded
	config.Replay, err = NewCaptchaReplayPolicy(rc)
	if err != nil {
		t.Fatal(err)
	}
	relaxed, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := relaxed.RestoreCaptchaIssue(prepared); got.state != nil || !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("an issue restored under a policy without CAPTCHA", err)
	}
}

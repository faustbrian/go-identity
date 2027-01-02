package risk

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// A use whose own signature no longer matches is refused even though its
// original issue restores, and the zero bridge matches no command.
func TestPasskeyCaptchaBridgeRefusesForgedUseAndZeroBridge(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	prepared := f.use.Prepared()
	prepared.Signature[0] ^= 1
	forged := CaptchaEvidenceUse{state: &captchaEvidenceUseState{request: f.use.state.request, prepared: prepared}}
	if _, err := f.custody.BindPasskeySigninCaptcha(forged, f.flow, f.command, f.assertion); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("a use with a forged signature bound", err)
	}
	if err := (PasskeySigninCaptchaBridge{}).MatchCommand(f.command); !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("the zero bridge matched a command", err)
	}
}

// The verified assertion binds only a discoverable ceremony whose intent
// context and credential records match the command's tenant, user and RP.
func TestPasskeyCaptchaVerifiedScopeRefusesEachMismatch(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	spec, err := passkeyCaptchaBaseCommand(f.command)
	if err != nil {
		t.Fatal(err)
	}
	base, err := f.assertion.Mutation()
	if err != nil {
		t.Fatal(err)
	}
	if !passkeyCaptchaVerifiedScope(base, spec.Binding) {
		t.Fatal("fixture: the verified assertion is out of scope")
	}
	kind := base
	kind.Ceremony.Intent.Kind = "get"
	actor := base
	actor.Ceremony.Intent.Context.ActorID = "other-actor"
	rp := base
	rp.Before.RPID = "other.example"
	if passkeyCaptchaVerifiedScope(kind, spec.Binding) {
		t.Error("a non-discoverable ceremony was in scope")
	}
	if passkeyCaptchaVerifiedScope(actor, spec.Binding) {
		t.Error("an intent for another actor was in scope")
	}
	if passkeyCaptchaVerifiedScope(rp, spec.Binding) {
		t.Error("a credential for another RP was in scope")
	}
}

// A prepared bridge needs a bounded RP ID and origin and a database-precision
// ceremony expiry.
func TestPasskeyCaptchaBridgeValidationRefusesRPAndExpiry(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	bridge, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil {
		t.Fatal(err)
	}
	base := bridge.Prepared()
	if !validPasskeyCaptchaBridge(base) {
		t.Fatal("fixture: the bound bridge is not valid")
	}
	noRP := base
	noRP.RPID = ""
	offMicrosecond := base
	offMicrosecond.CeremonyExpiresAt = base.CeremonyExpiresAt.Add(time.Nanosecond)
	if validPasskeyCaptchaBridge(noRP) || validPasskeyCaptchaBridge(offMicrosecond) {
		t.Fatal("a bridge without an RP ID or with an off-microsecond expiry was valid")
	}
}

// A ceremony created at a primary time within five minutes of year 10000
// expires beyond what JSON can encode, so its verified assertion cannot be
// committed: the bridge refuses it before reading the command's digest.
func TestPasskeyCaptchaBridgeRefusesAnUnencodableAssertion(t *testing.T) {
	f := passkeyCaptchaBridgeFixtureWithCeremonyAt(t, time.Date(9999, 12, 31, 23, 58, 0, 0, time.UTC))
	// Every step before the marshal passes for this fixture, so the refusal
	// can only come from encoding the mutation.
	m, err := f.assertion.Mutation()
	if err != nil {
		t.Fatal(err)
	}
	u := f.use.Prepared()
	issue, err := (CaptchaEvidenceIssuer{state: f.custody.state}).RestoreCaptchaIssue(u.Original)
	if err != nil || u.Original.Binding.Replay.Flow != f.flow.state.input {
		t.Fatal("fixture: the original CAPTCHA custody did not restore", err)
	}
	if _, err := issue.state.key.RestoreCaptchaUse(u); err != nil {
		t.Fatal("fixture: the CAPTCHA use did not restore", err)
	}
	spec, err := passkeyCaptchaBaseCommand(f.command)
	if err != nil || !passkeyCaptchaVerifiedScope(m, spec.Binding) {
		t.Fatal("fixture: the command or verified scope was refused", err)
	}
	if _, err := json.Marshal(m); err == nil {
		t.Fatal("fixture: the mutation encoded")
	}
	bridge, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if bridge.state != nil || !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("an assertion whose mutation cannot encode was bound", err)
	}
}

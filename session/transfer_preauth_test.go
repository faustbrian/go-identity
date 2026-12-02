package session

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTransferTargetPreAuthCannotUseLoginIntent(t *testing.T) {
	token, lookupKey, ordinary := preAuthFixture(t)
	ordinary.Binding.Intent.Action = SessionTransferConsumeAction
	ordinary.Binding.Intent.CallbackURL = ""
	if _, err := token.PreAuthDigest(lookupKey, ordinary.Binding); !errors.Is(err, ErrInvalidPreAuthTransaction) {
		t.Fatal("ordinary login framing accepted the dedicated transfer target action", err)
	}
	if _, err := NewPreAuthTransaction(ordinary); !errors.Is(err, ErrInvalidPreAuthTransaction) {
		t.Fatal("ordinary login storage accepted the dedicated transfer target action", err)
	}
}

func TestTransferTargetPreAuthBindsOriginalBrowserFlow(t *testing.T) {
	token, lookupKey, transfer := preAuthFixture(t)
	transfer.Binding.Intent.Purpose = PreAuthSessionTransfer
	transfer.Binding.Intent.Action = SessionTransferConsumeAction
	transfer.Binding.Intent.Remember = RememberPolicy{}
	transfer.Binding.Intent.CallbackURL = ""
	binding := transfer.Binding
	fresh := binding.IssuedAt
	var err error
	transfer.Cookie, err = token.PreAuthDigest(lookupKey, binding)
	if err != nil {
		t.Fatal("digest for target flow", err)
	}
	stored, err := NewPreAuthTransaction(transfer)
	if err != nil || stored.Check(fresh, binding, transfer.Cookie) != nil {
		t.Fatal("original target cookie did not match the stored flow", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*PreAuthBinding)
	}{
		{"another original flow", func(b *PreAuthBinding) { b.ID = "AgICAgICAgICAgICAgICAg" }},
		{"another configured origin", func(b *PreAuthBinding) { b.Intent.Origin = "https://different.test" }},
		{"changed target policy version", func(b *PreAuthBinding) { b.Intent.PolicyVersion++ }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			other := binding
			variant.change(&other)
			d, err := token.PreAuthDigest(lookupKey, other)
			if err != nil || d == transfer.Cookie {
				t.Fatal("different flow bound to the original target digest", err)
			}
			if !errors.Is(stored.Check(fresh, binding, d), ErrPreAuthDenied) {
				t.Fatal("another flow's digest admitted to the original target")
			}
		})
	}
	if !errors.Is(stored.Check(binding.ExpiresAt, binding, transfer.Cookie), ErrPreAuthDenied) {
		t.Fatal("target flow accepted at its original expiry")
	}
}

func TestTransferTargetPreAuthIssuerKeepsSourceLifetimeUnselected(t *testing.T) {
	login, _, executor, clock := preAuthIssuerFixture(t)
	config := login.config
	config.Purpose = PreAuthSessionTransfer
	config.Action = SessionTransferConsumeAction
	config.CallbackURL = ""
	issuer, err := NewPreAuthIssuer(executor, config)
	if err != nil {
		t.Fatal("compose exact HTTPS target issuer", err)
	}
	in := PreAuthPrepareInput{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant", CorrelationID: "transfer-target"}
	_, _, loginSpec := preAuthFixture(t)
	withRemember := in
	withRemember.Remember = loginSpec.Binding.Intent.Remember
	if _, err := issuer.Prepare(withRemember); err == nil {
		t.Fatal("target supplied a new session lifetime")
	}
	withIdentifier := in
	withIdentifier.IdentifierBinding = [32]byte{1}
	if _, err := issuer.Prepare(withIdentifier); err == nil {
		t.Fatal("target accepted login identifier custody")
	}
	for _, invalid := range []struct{ origin, callback, action string }{
		{"http://127.0.0.1", "", SessionTransferConsumeAction},
		{config.Origin, config.Origin + "/redirect", SessionTransferConsumeAction},
		{config.Origin, "", "identity.password.signin"},
	} {
		changed := config
		changed.Origin, changed.CallbackURL, changed.Action = invalid.origin, invalid.callback, invalid.action
		if _, err := NewPreAuthIssuer(executor, changed); !errors.Is(err, ErrInvalidIssuer) {
			t.Fatal("invalid target was enabled", err)
		}
	}
	prepared, err := issuer.Prepare(in)
	if err != nil {
		t.Fatal("prepare original transfer target", err)
	}
	result, err := issuer.Issue(context.Background(), prepared)
	if err != nil || !result.Cookie.HttpOnly || !result.Cookie.Secure || result.Cookie.Domain != "" {
		t.Fatal("committed target credential was not host-only", err)
	}
	flow, err := result.Flow.Bindings()
	if err != nil || flow.Binding.Intent.Purpose != PreAuthSessionTransfer || flow.Binding.Intent.Remember != (RememberPolicy{}) || !flow.Binding.ExpiresAt.Equal(clock.now.Add(5*time.Minute)) {
		t.Fatal("issuer changed original target intent or flow expiry", err)
	}
	wire, err := result.Token.Reveal()
	if err != nil {
		t.Fatal("committed flow has no cookie credential", err)
	}
	token, err := ParseToken(wire)
	if err != nil {
		t.Fatal("issued cookie did not parse", err)
	}
	digest, err := token.PreAuthDigest(config.LookupKey, flow.Binding)
	if err != nil || result.Flow.Check(clock.now, flow.Binding, digest) != nil {
		t.Fatal("issued cookie does not prove its original target flow", err)
	}
}

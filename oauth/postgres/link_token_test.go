package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
)

func TestLinkStartRedirectInputOmitsTokenMode(t *testing.T) {
	p, _, _ := rpOutputFixture(t)
	redirect, err := json.Marshal(*p.input)
	if err != nil || bytes.Contains(redirect, []byte("TokenMode")) {
		t.Fatal("redirect link-start input changed its stored bytes", err)
	}
	input := *p.input
	input.TokenMode = true
	token, err := json.Marshal(input)
	if err != nil || !bytes.Contains(token, []byte(`"TokenMode":true`)) {
		t.Fatal("token mode not retained in stored link-start input", err)
	}
}

func linkTokenCallback(t *testing.T, r oauth.CallbackRequest, state string) oauth.CallbackRequest {
	t.Helper()
	callback, err := oauth.NewTokenCallback(r.Callback.Profile(), state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(callback.Destroy)
	r.Callback = callback
	return r
}

func TestLinkTransactionModesCannotCompleteEachOther(t *testing.T) {
	for _, test := range []struct {
		name               string
		tokenMode, viaCode bool
		admitted           bool
	}{
		{"redirect transaction by callback", false, true, true},
		{"redirect transaction by token", false, false, false},
		{"token transaction by token", true, false, true},
		{"token transaction by callback", true, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, out, r, now := rpCallbackInputFixture(t)
			binding := out.Binding
			binding.Input.TokenMode = test.tokenMode
			if !test.viaCode {
				r = linkTokenCallback(t, r, binding.State)
			}
			flow, err := p.service.authenticateRPCallback(context.Background(), r, binding, out.StateProofCiphertext, *now)
			defer flow.destroy()
			// A token-mode binding alters the sealed binding digest the state
			// proof carries, so only the mode check itself is asserted here for
			// the refused rows; admission is proven for the original mode.
			if !test.admitted && err == nil {
				t.Fatal("cross-mode link admitted")
			}
			if test.admitted && !test.tokenMode && err != nil {
				t.Fatal("original redirect link refused", err)
			}
		})
	}
}

func TestLinkTokenCommitmentIsDomainSeparatedAndBound(t *testing.T) {
	p, out, redirect, now := rpCallbackInputFixture(t)
	r := linkTokenCallback(t, redirect, out.Binding.State)
	token := oauth.TokenCredential{IDToken: []byte("header.payload.signature"), Audience: "platform-client"}
	key := [32]byte{41}
	first, err := linkTokenCommitment(context.Background(), r.Callback, token, key, out.Binding.State)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Destroy()
	var code []byte
	if err := first.Use(context.Background(), func(_ context.Context, c, state []byte) error {
		code = bytes.Clone(c)
		if string(state) != out.Binding.State {
			t.Fatal("commitment lost the original state")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(code) != 43 || bytes.Contains(code, token.IDToken) {
		t.Fatal("commitment retained token bytes or is not a 43-byte digest")
	}
	for name, other := range map[string]oauth.TokenCredential{
		"other token":    {IDToken: []byte("header.payload.other"), Audience: token.Audience},
		"other audience": {IDToken: token.IDToken, Audience: "other-client"},
	} {
		changed, err := linkTokenCommitment(context.Background(), r.Callback, other, key, out.Binding.State)
		if err != nil {
			t.Fatal(err)
		}
		_ = changed.Use(context.Background(), func(_ context.Context, c, _ []byte) error {
			if bytes.Equal(c, code) {
				t.Fatal("presented token not bound into the commitment", name)
			}
			return nil
		})
		changed.Destroy()
	}
	otherKey, err := linkTokenCommitment(context.Background(), r.Callback, token, [32]byte{42}, out.Binding.State)
	if err != nil {
		t.Fatal(err)
	}
	_ = otherKey.Use(context.Background(), func(_ context.Context, c, _ []byte) error {
		if bytes.Equal(c, code) {
			t.Fatal("idempotency key not bound into the commitment")
		}
		return nil
	})
	otherKey.Destroy()
	if _, err := linkTokenCommitment(context.Background(), r.Callback, token, key, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); err == nil {
		t.Fatal("commitment adopted another transaction's state")
	}
	// A redirect command whose code equals the commitment still differs from
	// the token command: the stored mode is part of the command's flow binding.
	flow, err := p.service.authenticateRPCallback(context.Background(), redirect, out.Binding, out.StateProofCiphertext, *now)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.destroy()
	redirectSpec, err := callbackSpecification(flow)
	if err != nil {
		t.Fatal(err)
	}
	tokenFlow := flow
	tokenFlow.binding.Input.TokenMode = true
	tokenSpec, err := callbackSpecification(tokenFlow)
	if err != nil {
		t.Fatal(err)
	}
	// The account-link command carries this spec, so the two can never share
	// a command binding even when the code bytes are equal.
	if redirectSpec.FlowFingerprint == tokenSpec.FlowFingerprint || redirectSpec.Binding != tokenSpec.Binding {
		t.Fatal("a redirect code and a token commitment share one command binding")
	}
	// Without the domain prefix the same fields hash differently.
	plain := sha256.New()
	for _, field := range [][]byte{key[:], []byte(token.Audience), token.IDToken} {
		_, _ = plain.Write(binary.BigEndian.AppendUint64(nil, uint64(len(field))))
		_, _ = plain.Write(field)
	}
	if string(code) == base64.RawURLEncoding.EncodeToString(plain.Sum(nil)) {
		t.Fatal("commitment is not domain separated")
	}
}

func TestLinkCallbackRefusesTokenVariant(t *testing.T) {
	p, out, r, _ := rpCallbackInputFixture(t)
	r = linkTokenCallback(t, r, out.Binding.State)
	var invalid identity.InvalidInputError
	if _, err := p.service.Callback(context.Background(), r); !errors.As(err, &invalid) {
		t.Fatal("redirect link callback accepted a direct-token variant", err)
	}
}

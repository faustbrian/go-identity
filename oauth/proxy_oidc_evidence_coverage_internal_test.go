package oauth

import (
	"errors"
	"testing"
	"time"

	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
)

// proxyOIDCSteppingClock returns its instants in order, then repeats the
// last, so a check after begin observes a later time.
type proxyOIDCSteppingClock struct {
	points []time.Time
	reads  int
}

func (c *proxyOIDCSteppingClock) Now() time.Time {
	i := min(c.reads, len(c.points)-1)
	c.reads++
	return c.points[i]
}

// The codec constructor refuses missing dependencies and duplicate or
// malformed retained keys.
func TestProxyOIDCEvidenceCodecConstructorRefusals(t *testing.T) {
	_, clock, crypto, _, _ := proxyOIDCEvidenceFixture(t)
	if _, err := NewProxyOIDCEvidenceCodec(nil, clock, "proxy-v1", nil); err == nil {
		t.Fatal("a codec without crypto was admitted")
	}
	for name, retained := range map[string][]string{"duplicate of active": {"proxy-v1"}, "malformed": {"bad key"}, "repeated": {"proxy-v2", "proxy-v2"}} {
		if _, err := NewProxyOIDCEvidenceCodec(crypto, clock, "proxy-v1", retained); err == nil {
			t.Fatal(name, "retained key was admitted")
		}
	}
}

// Seal and Open re-read the clock before returning; a binding that expired
// while the envelope was produced or opened is refused.
func TestProxyOIDCEvidenceRefusesABindingThatExpiresMidOperation(t *testing.T) {
	codec, clock, _, binding, profile := proxyOIDCEvidenceFixture(t)
	wire, err := codec.Seal(t.Context(), binding, profile)
	if err != nil {
		t.Fatal(err)
	}
	late := binding.ExpiresAt.Add(time.Second)
	codec.clock = &proxyOIDCSteppingClock{points: []time.Time{clock.now, late}}
	if _, err := codec.Seal(t.Context(), binding, profile); !isKind(err, Unavailable) {
		t.Fatal("a seal that outlived its binding was returned", err)
	}
	// Expiry after the envelope was produced but before the wire is
	// returned is refused too.
	codec.clock = &proxyOIDCSteppingClock{points: []time.Time{clock.now, clock.now, late}}
	if _, err := codec.Seal(t.Context(), binding, profile); !isKind(err, Unavailable) {
		t.Fatal("a sealed wire that outlived its binding was returned", err)
	}
	codec.clock = &proxyOIDCSteppingClock{points: []time.Time{clock.now, late}}
	if _, err := codec.Open(t.Context(), binding, wire); !isKind(err, InvalidProof) {
		t.Fatal("an open that outlived its binding was returned", err)
	}
}

// Open authenticates the exact canonical record: a correctly sealed but
// non-canonical encoding of the same profile is refused.
func TestProxyOIDCEvidenceRefusesANonCanonicalRecord(t *testing.T) {
	codec, _, crypto, binding, _ := proxyOIDCEvidenceFixture(t)
	aad, err := binding.context("proxy-v1")
	if err != nil {
		t.Fatal(err)
	}
	at := codec.clock.Now()
	plain := []byte(`{"Subject":"private-provider-subject" ,"IssuedAt":"` + at.Add(-time.Minute).Format(time.RFC3339Nano) + `","ExpiresAt":"` + at.Add(3*time.Minute).Format(time.RFC3339Nano) + `","AuthenticationTime":"` + at.Add(-3*time.Minute).Format(time.RFC3339Nano) + `","EvidenceExpiresAt":"` + at.Add(2*time.Minute).Format(time.RFC3339Nano) + `","HasAuthenticationTime":true}`)
	envelope, err := crypto.Encrypt(t.Context(), secretenvelope.EncryptRequest{Plaintext: plain, KeyReference: "proxy-v1", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := envelope.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := codec.Open(t.Context(), binding, wire); !isKind(err, InvalidProof) {
		t.Fatal("a non-canonical record was opened", err)
	}
}

func isKind(err error, kind ErrorKind) bool {
	var failure *Error
	return errors.As(err, &failure) && failure.Kind() == kind
}

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The link callback verifies its database-stamped state capability with a
// payload skew. A capability that expired one second ago on the verifying
// clock lies inside that skew, and crossClockCapabilityCurrent must still
// refuse it.
func TestRPCallbackRefusesStateExpiredWithinTheSkew(t *testing.T) {
	p, out, r, _ := rpCallbackInputFixture(t)
	expires := out.Binding.ExpiresAt
	// Only the verifying service's clock passes the expiry; the issuer's
	// consumption preparation keeps the fixture clock.
	original := p.service.config
	p.service.config = func() LinkServiceConfig {
		c := original()
		c.Capability.Crypto.Clock = func() time.Time { return expires.Add(time.Second) }
		return c
	}
	flow, err := p.service.authenticateRPCallback(context.Background(), r, out.Binding, out.StateProofCiphertext, expires.Add(-time.Second))
	if err == nil {
		flow.destroy()
		t.Fatal("link callback admitted a state capability expired within the skew")
	}
	if !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("expired state capability was not a definite denial", err)
	}
}

// The sign-in callback is judged the same way: its state capability expired
// one second ago on the verifying clock, inside the payload skew.
func TestSigninCallbackRefusesStateExpiredWithinTheSkew(t *testing.T) {
	p, out, r, _ := signinCallbackInputFixture(t)
	stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	expires := out.Binding.ExpiresAt
	p.service.config.Capability.Crypto.Clock = func() time.Time { return expires.Add(time.Second) }
	flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, expires.Add(-time.Second))
	if err == nil {
		flow.destroy()
		t.Fatal("sign-in callback admitted a state capability expired within the skew")
	}
	if !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("expired state capability was not a definite denial", err)
	}
}

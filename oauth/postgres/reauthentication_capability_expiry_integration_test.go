//go:build integration

package postgres

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
)

// The reauthentication callback verifies its database-stamped state
// capability with a payload skew. A capability that expired one second ago on
// the verifying clock lies inside that skew, and crossClockCapabilityCurrent
// must still refuse it before any provider exchange.
func TestReauthenticationCallbackRefusesStateExpiredWithinTheSkew(t *testing.T) {
	fixture := reauthenticationNativeFixture(t)
	ctx, s := fixture.ctx, fixture.service
	first, err := s.Start(ctx, fixture.startRequest(t, "native-reauthentication-expired-state"))
	if err != nil {
		t.Fatal("original authenticated RP start", err)
	}
	callback := fixture.callback(t, first, "fresh")
	defer callback.Input.Destroy()
	// Only the verifying service's clock passes the expiry; the capability
	// issuer built with the service keeps the system clock.
	expires := first.ExpiresAt
	s.config.Capability.Crypto.Clock = func() time.Time { return expires.Add(time.Second) }
	count := fixture.provider.calls.Load()
	out, err := s.Callback(ctx, callback)
	if err == nil || out.Proof != (auth.ReauthenticationProof{}) {
		t.Fatal("reauthentication callback admitted a state capability expired within the skew", err)
	}
	if fixture.provider.calls.Load() != count {
		t.Fatal("expired state capability reached the provider")
	}
}

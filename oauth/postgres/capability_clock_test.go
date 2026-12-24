package postgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// callbackCapabilityConfig is a capability service on a fixed clock.
func callbackCapabilityConfig(t *testing.T, now time.Time) capability.ServiceConfig {
	t.Helper()
	signer, err := capability.NewHMACSHA256Signer("callback-key", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.test", ID: "callback-key", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	return capability.ServiceConfig{Issuer: "https://identity.test", Signer: signer, Resolver: resolver, Clock: func() time.Time { return now }, Limits: capability.DefaultLimits()}
}

// Start stamps the callback state capability with database time truncated
// to the second; the callback verifies it on the application clock. A stamp
// leading that clock within identity.MaximumStampLead verifies and is current,
// one further ahead is refused, and the skew never extends the expiry.
func TestCallbackCapabilityVerifiesDatabaseStampAcrossClocks(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		issued   time.Time
		expires  time.Time
		admitted bool
	}{
		{"database leads the application by 2s", now.Add(2 * time.Second), now.Add(time.Minute), true},
		{"database leads the application by 1s", now.Add(time.Second), now.Add(time.Minute), true},
		{"database trails the application by 2s", now.Add(-2 * time.Second), now.Add(time.Minute), true},
		{"database leads just past the maximum stamp lead", now.Add(identity.MaximumStampLead + time.Second), now.Add(time.Minute), false},
		{"expired within the skew", now.Add(-time.Minute), now.Add(-time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, err := capability.NewService(callbackCapabilityConfig(t, tc.issued))
			if err != nil {
				t.Fatal(err)
			}
			proof, _, err := issuer.Issue(context.Background(), capability.Payload{Version: 1, Issuer: "https://identity.test", Audiences: []string{"identity"}, Subject: "user", Tenant: "tenant", Resource: "transaction", Operation: "identity.oauth.callback", ID: "callback-state", IssuedAt: tc.issued, NotBefore: tc.issued, ExpiresAt: tc.expires, MaxUses: 1})
			if err != nil {
				t.Fatal(err)
			}
			verify := crossClockCapabilityConfig(callbackCapabilityConfig(t, now))
			crypto, err := capability.NewService(verify)
			if err != nil {
				t.Fatal(err)
			}
			grant, err := crypto.Verify(context.Background(), proof, "identity.oauth.callback", "identity")
			admitted := err == nil && crossClockCapabilityCurrent(verify, grant)
			if admitted != tc.admitted {
				t.Fatalf("admitted=%v, want %v: %v", admitted, tc.admitted, err)
			}
		})
	}
}

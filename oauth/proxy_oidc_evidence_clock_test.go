package oauth

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The production database clock issues the binding. Sealing and opening judge
// it on this host's clock, which may trail or lead that clock: within
// identity.MaximumStampLead the evidence is sealed and opened, beyond it both
// are refused.
func TestProxyOIDCEvidenceJudgesDatabaseIssuedBindingAcrossClocks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lead     time.Duration
		admitted bool
	}{
		{"database leads this host by 2s", 2 * time.Second, true},
		{"database leads this host by 100ms", 100 * time.Millisecond, true},
		{"database trails this host by 2s", -2 * time.Second, true},
		{"database leads beyond the maximum stamp lead", identity.MaximumStampLead + 3*time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			codec, clock, _, binding, original := proxyOIDCEvidenceFixture(t)
			binding.IssuedAt = clock.now.Add(tc.lead).Truncate(time.Second)
			wire, err := codec.Seal(context.Background(), binding, original)
			if !tc.admitted {
				if err == nil {
					t.Fatal("a binding issued beyond the maximum stamp lead was sealed")
				}
				return
			}
			if err != nil {
				t.Fatal("a binding issued across clocks was not sealed", tc.lead, err)
			}
			if _, err := codec.Open(context.Background(), binding, wire); err != nil {
				t.Fatal("a binding issued across clocks was not opened", tc.lead, err)
			}
		})
	}
}

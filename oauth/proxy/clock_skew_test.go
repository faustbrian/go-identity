package oauthproxy

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
)

// proxyClockSkews are the offsets of this host's clock from the production
// database clock that issued the binding: negative trails it, positive leads.
var proxyClockSkews = []struct {
	name     string
	offset   time.Duration
	admitted bool
}{
	{"host trails the database by 2s", -2 * time.Second, true},
	{"host trails the database by 100ms", -100 * time.Millisecond, true},
	{"host leads the database by 2s", 2 * time.Second, true},
	{"host trails beyond the maximum stamp lead", -identity.MaximumStampLead - 3*time.Second, false},
}

// The production callback and its command owner judge a binding the
// production database issued on this host's clock, across the skew.
func TestProductionCallbackJudgesDatabaseIssuedBindingAcrossClocks(t *testing.T) {
	issued := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	b := oauth.ProxyOIDCEvidenceBinding{IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}
	for _, skew := range proxyClockSkews {
		t.Run(skew.name, func(t *testing.T) {
			now := issued.Add(skew.offset)
			p := &ProductionCallback{clock: fixtureClock{now}}
			if got := p.current(b); got != skew.admitted {
				t.Fatalf("current = %v, want %v", got, skew.admitted)
			}
			prepared := CallbackPrepared{disposition: CallbackForwarded, envelope: []byte{1}, issuedAt: issued, until: issued.Add(time.Minute)}
			if got := prepared.disclosableAt(now); got != skew.admitted {
				t.Fatalf("disclosableAt = %v, want %v", got, skew.admitted)
			}
		})
	}
}

package oauthproxy

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// A stored binding whose lifetime is inside year 9999 only in its own zone is
// year 10000 in UTC, where the evidence is framed. validRecord refuses it.
func TestValidRecordRefusesTimesOutsideUTCYears(t *testing.T) {
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: 8 * time.Hour, IdleTTL: time.Hour, RefreshAfter: 10 * time.Minute, FreshFor: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	binding := oauth.ProxyOIDCEvidenceBinding{TenantID: "tenant-a", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TransactionID: "AgICAgICAgICAgICAgICAg",
		RequestFingerprint: sha256.Sum256([]byte("original")), ClaimsProfile: "minimum", ClaimsVersion: 1, Remember: remember,
		IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}
	if !validRecord(binding) {
		t.Fatal("fixture binding is invalid")
	}
	binding.IssuedAt = time.Date(9999, 12, 31, 18, 58, 0, 0, time.FixedZone("west", -5*3600))
	binding.ExpiresAt = binding.IssuedAt.Add(2 * time.Minute)
	if binding.ExpiresAt.Year() != 9999 || binding.ExpiresAt.UTC().Year() != 10000 {
		t.Fatal("fixture does not straddle the UTC year boundary")
	}
	if validRecord(binding) {
		t.Fatal("a record whose UTC expiry is year 10000 was accepted")
	}
}

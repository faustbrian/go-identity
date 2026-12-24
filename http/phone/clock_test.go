package phonehttp

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// clockSkews stamp a database-written value as PostgreSQL ahead of or behind
// this host's application clock would: within identity.MaximumStampLead both
// directions are admitted, beyond it the stamp is refused.
var clockSkews = []struct {
	name     string
	ahead    time.Duration
	admitted bool
}{
	{"database 2s ahead", 2 * time.Second, true},
	{"database 100ms behind", -100 * time.Millisecond, true},
	{"database beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
}

func TestSignupVerifyAcrossClocks(t *testing.T) {
	for _, tc := range clockSkews {
		t.Run(tc.name, func(t *testing.T) {
			e, n := signupVerifyResult(t)
			stamped := e.Now
			e.Now = stamped.Add(-tc.ahead)
			if signupVerifySourceCurrent(signupVerifyOriginal(stamped.Add(time.Minute)), e.Now) != tc.admitted {
				t.Fatal("database-stamped signup challenge across clocks", tc.ahead)
			}
			out, cookie, _, err := projectSignupVerifyResult(context.Background(), e, n, nil)
			if tc.admitted && (err != nil || !out.Verified || cookie == "") {
				t.Fatal("database-stamped session within the maximum stamp lead was refused", tc.ahead, err)
			}
			if !tc.admitted && (err == nil || out.Verified || cookie != "") {
				t.Fatal("database-stamped session beyond the maximum stamp lead was projected", tc.ahead)
			}
		})
	}
}

func TestPasswordResetRiskAcrossClocks(t *testing.T) {
	ref, err := risk.ParseRiskEvidenceRef("re1.1." + strings.Repeat("A", 43) + "." + strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	result := risk.PhoneEvidenceResult{Outcome: risk.EvidenceCommitted, Evidence: risk.RiskEvidence{Reference: ref, Purpose: "phone-password-reset-initiate", IssuedAt: issued, ExpiresAt: issued.Add(time.Minute), MaxUses: 1}}
	for _, tc := range clockSkews {
		t.Run(tc.name, func(t *testing.T) {
			if passwordResetRiskAdmitted(result, "phone-password-reset-initiate", issued.Add(-tc.ahead)) != tc.admitted {
				t.Fatal("database-stamped risk evidence across clocks", tc.ahead)
			}
		})
	}
	if passwordResetRiskAdmitted(result, "phone-password-reset-initiate", issued.Add(time.Minute)) {
		t.Fatal("expired risk evidence admitted")
	}
}

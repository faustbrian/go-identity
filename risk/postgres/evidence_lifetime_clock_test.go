package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// The encrypted evidence journal binds a record whose issued_at is database
// time and whose expiry derives from the application clock. A record issued
// while the database trails by 3s lives 2m3s and is sealed; one living beyond
// identity.MaximumStampLead past two minutes is refused.
func TestEvidenceRecordAADAdmitsTheStampLead(t *testing.T) {
	issue, _ := evaluatedIssue(t, risk.PhoneResetInitiation)
	record, err := issue.Materialize(issue.Prepared().PreparedAt.Add(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	c, err := MapIssue(issue, issueBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := c.Feature()
	captcha, _ := captchaIssueFixture(t, captchaFlowFixture())
	cc, err := MapCaptchaIssue(captcha, captchaCommandBinding(captcha.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	cs, _ := cc.Feature()
	captchaRecord, err := captcha.Materialize(captcha.Prepared().PreparedAt.Add(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		lifetime time.Duration
		sealed   bool
	}{
		{2*time.Minute + 3*time.Second, true},
		{2*time.Minute + identity.MaximumStampLead, true},
		{2*time.Minute + identity.MaximumStampLead + time.Microsecond, false},
	} {
		r := record
		r.IssuedAt = r.ExpiresAt.Add(-tc.lifetime)
		if _, err := recordAAD(s.Binding, r); (err == nil) != tc.sealed {
			t.Fatal("phone evidence lifetime", tc.lifetime, err)
		}
		cr := captchaRecord
		cr.IssuedAt = cr.ExpiresAt.Add(-tc.lifetime)
		if _, err := captchaRecordAAD(cs.Binding, cr); (err == nil) != tc.sealed {
			t.Fatal("CAPTCHA evidence lifetime", tc.lifetime, err)
		}
	}
}

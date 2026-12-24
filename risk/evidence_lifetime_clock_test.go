package risk

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// A phone evidence expiry may be the full two minutes after the application
// clock's preparation. Issued at database time 3s behind that clock, the
// record lives 2m3s: within identity.MaximumStampLead of the ceiling, so it is
// a valid record. A record living beyond the lead is not.
func TestPhoneEvidenceRecordLifetimeAdmitsTheStampLead(t *testing.T) {
	now := testContext().Now
	var issue EvidenceIssue
	executor := evidenceExecutor{resolve: missingEvidence, execute: func(_ context.Context, i EvidenceIssue) (EvidenceExecution, error) {
		issue = i
		r, err := i.Materialize(now)
		if err != nil {
			t.Fatal(err)
		}
		return NewEvidenceExecution(i.Intent(), EvidenceCommitted, r)
	}}
	config := issuerConfig(t, &now, executor)
	issuer, err := NewPhoneEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Evaluate(context.Background(), issuanceRequest()); err != nil || issue.state == nil {
		t.Fatal(err)
	}
	p := issue.Prepared()
	p.ExpiresAt = p.PreparedAt.Add(2 * time.Minute)
	p.Signature = preparedEvidenceSignature(config.Keys[0], p)
	full, err := config.Keys[0].RestoreIssue(p)
	if err != nil {
		t.Fatal(err)
	}
	record, err := full.Materialize(p.PreparedAt.Add(-3 * time.Second))
	if err != nil {
		t.Fatal("database issuance 3s behind preparation denied", err)
	}
	if record.ExpiresAt.Sub(record.IssuedAt) != 2*time.Minute+3*time.Second {
		t.Fatal("fixture lifetime", record.ExpiresAt.Sub(record.IssuedAt))
	}
	if _, err := NewEvidenceExecution(full.Intent(), EvidenceCommitted, record); err != nil {
		t.Fatal("record 3s beyond the two-minute ceiling refused", err)
	}
	if _, err := full.Materialize(p.PreparedAt.Add(-identity.MaximumStampLead - time.Microsecond)); err == nil {
		t.Fatal("database issuance beyond the stamp lead admitted")
	}
}

// The CAPTCHA fixture's provider validity and Lifetime are both two minutes,
// so its expiry is two minutes after the application clock's preparation.
// Committed at database time 3s behind it, the record lives Lifetime+3s.
func TestCaptchaEvidenceRecordLifetimeAdmitsTheStampLead(t *testing.T) {
	for _, tc := range []struct {
		name     string
		database time.Duration
		commits  bool
	}{
		{"database 3s behind", -3 * time.Second, true},
		{"database 2s ahead", 2 * time.Second, true},
		{"database beyond the stamp lead behind", -identity.MaximumStampLead - time.Microsecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := testContext().Now
			var lifetime time.Duration
			executor := captchaExecutor{resolve: captchaMissing, execute: func(_ context.Context, i CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
				r, err := i.Materialize(now.Add(tc.database))
				if err != nil {
					return CaptchaEvidenceExecution{}, err
				}
				lifetime = r.ExpiresAt.Sub(r.IssuedAt)
				return NewCaptchaEvidenceExecution(i.Intent(), EvidenceCommitted, r)
			}}
			s, err := NewCaptchaEvidenceIssuer(captchaIssuerConfig(t, &now, executor))
			if err != nil {
				t.Fatal(err)
			}
			i, err := s.Prepare(captchaRequest(t), []byte("provider-token"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.Issue(context.Background(), i, []byte("provider-token"))
			if (got.Outcome == EvidenceCommitted) != tc.commits {
				t.Fatal("CAPTCHA evidence across clocks", got.Outcome, lifetime, err)
			}
		})
	}
}

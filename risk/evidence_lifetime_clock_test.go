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

// A phone evidence record issued 3s behind its application-clock preparation
// lives 2m3s. Its use declaration must restore, recheck and prepare the use
// counters like any other record, while a declaration living beyond the
// evidence record ceiling is refused.
func TestPhoneEvidenceUseAdmitsRecordLifetimeWithinTheLead(t *testing.T) {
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
	original := issuanceRequest()
	if _, err := issuer.Evaluate(context.Background(), original); err != nil || issue.state == nil {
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
		t.Fatal(err)
	}
	use := PreparedEvidenceUse{Binding: p.Binding, ConsumerCommandID: "AgICAgICAgICAgICAgICAg", ConsumerActor: "phone-service", EvidenceDigest: record.EvidenceDigest, ProofDigest: record.ProofDigest, IssuedAt: record.IssuedAt, CheckedAt: p.PreparedAt.Add(time.Second), ExpiresAt: record.ExpiresAt}
	use.Signature = useEvidenceSignature(config.Keys[0], use)
	if _, err := config.Keys[0].RestoreUse(use); err != nil {
		t.Fatal("use of a 2m3s record did not restore", err)
	}
	if _, err := issuer.RecheckUse(original, use, p.PreparedAt.Add(2*time.Second)); err != nil {
		t.Fatal("use of a 2m3s record failed its recheck", err)
	}
	if _, err := issuer.PrepareUseCounters(original, use, p.PreparedAt.Add(2*time.Second)); err != nil {
		t.Fatal("use of a 2m3s record could not prepare its counters", err)
	}
	beyond := use
	beyond.IssuedAt = beyond.ExpiresAt.Add(-evidenceRecordCeiling - time.Microsecond)
	beyond.Signature = useEvidenceSignature(config.Keys[0], beyond)
	if _, err := config.Keys[0].RestoreUse(beyond); err == nil {
		t.Fatal("use of a record beyond the ceiling restored")
	}
}

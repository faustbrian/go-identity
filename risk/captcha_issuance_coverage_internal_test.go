package risk

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// committedCaptcha issues once through a committing executor and returns the
// issuer, its intent, the issue the executor was handed and its record.
func committedCaptcha(t *testing.T) (CaptchaEvidenceIssuer, CaptchaEvidenceIntent, CaptchaEvidenceIssue, CaptchaEvidenceRecord) {
	t.Helper()
	now := testContext().Now
	var issue CaptchaEvidenceIssue
	var record CaptchaEvidenceRecord
	config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing, execute: func(_ context.Context, i CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
		issue = i
		r, err := i.Materialize(now)
		if err != nil {
			return CaptchaEvidenceExecution{}, err
		}
		record = r
		return NewCaptchaEvidenceExecution(i.Intent(), EvidenceCommitted, r)
	}})
	issuer, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := issuer.Prepare(captchaRequest(t), []byte("synthetic-token"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := issuer.Issue(context.Background(), intent, []byte("synthetic-token")); err != nil || got.Outcome != EvidenceCommitted {
		t.Fatal("fixture: no captcha evidence committed", err)
	}
	return issuer, intent, issue, record
}

// Prepare refuses a token the replay policy cannot bind, a reference outside
// canonical ce1 syntax is refused, and zero values project to zero.
func TestCaptchaEvidencePrepareParseAndZeroValues(t *testing.T) {
	now := testContext().Now
	issuer, err := NewCaptchaEvidenceIssuer(captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Prepare(captchaRequest(t), nil); !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Fatal("an empty token was prepared", err)
	}
	part := strings.Repeat("A", 43)
	for name, value := range map[string]string{
		"zero version":      "ce1.0." + part + "." + part,
		"padded version":    "ce1.01." + part + "." + part,
		"non-base64 nonce":  "ce1.1." + strings.Repeat("!", 43) + "." + part,
		"non-base64 digest": "ce1.1." + part + "." + strings.Repeat("!", 43),
	} {
		if _, err := ParseCaptchaEvidenceRef(value); !errors.Is(err, ErrInvalidEvidenceExecution) {
			t.Error("reference with a", name, "parsed", err)
		}
	}
	if (CaptchaEvidenceIntent{}).Bindings() != nil || (CaptchaEvidenceIssue{}).Intent().state != nil {
		t.Fatal("zero captcha evidence projected state")
	}
}

// A restored native intent digests only under its own key version.
func TestCaptchaNativeIntentDigestIsKeyBound(t *testing.T) {
	issuer, _, issue, _ := committedCaptcha(t)
	restored, err := issuer.RestoreCaptchaIssue(issue.Prepared())
	if err != nil {
		t.Fatal(err)
	}
	other := EvidenceKey{version: 2, signing: [32]byte{7}, digest: [32]byte{8}}
	if captchaIntentDigest(restored.Intent(), other) != ([32]byte{}) {
		t.Fatal("native intent digested under another key version")
	}
}

// Recover refuses a nil, finished or foreign request and an unusable clock,
// conserves unknown when resolution fails, and refuses a committed record off
// the database microsecond, for an unconfigured hostname, whose reference
// names another key version or does not parse, or whose signature does not
// authenticate.
func TestCaptchaEvidenceRecoverRefusals(t *testing.T) {
	issuer, intent, _, record := committedCaptcha(t)
	_, foreign, _, _ := committedCaptcha(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if got, err := issuer.Recover(nil, intent); got != (CaptchaEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Fatal("nil context recovered", err)
	}
	if got, err := issuer.Recover(context.Background(), foreign); got != (CaptchaEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Fatal("foreign intent recovered", err)
	}
	if got, err := issuer.Recover(cancelled, intent); got != (CaptchaEvidenceResult{}) || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context recovered", err)
	}
	now := testContext().Now
	var answer func(CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error)
	config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
		return answer(i)
	}})
	clockValid := true
	config.Clock = func() time.Time {
		if !clockValid {
			return time.Time{}
		}
		return now
	}
	recovering, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	mine, err := recovering.Prepare(captchaRequest(t), []byte("synthetic-token"))
	if err != nil {
		t.Fatal(err)
	}
	clockValid = false
	if got, err := recovering.Recover(context.Background(), mine); got != (CaptchaEvidenceResult{}) || !errors.Is(err, ErrInvalidContext) {
		t.Fatal("recovered with an unusable clock", err)
	}
	clockValid = true
	answer = func(CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
		return CaptchaEvidenceExecution{}, errors.New("primary unavailable")
	}
	if got, err := recovering.Recover(context.Background(), mine); got.Outcome != EvidenceUnknown || !errors.Is(err, ErrEvidenceUnavailable) {
		t.Fatal("failed resolution was not unknown", got.Outcome, err)
	}
	for name, forge := range map[string]func(*CaptchaEvidenceRecord){
		"issued off microsecond": func(r *CaptchaEvidenceRecord) { r.IssuedAt = r.IssuedAt.Add(time.Nanosecond) },
		"unconfigured hostname":  func(r *CaptchaEvidenceRecord) { r.Hostname = "other.example" },
		"reference key version":  func(r *CaptchaEvidenceRecord) { r.Reference.value = "ce1.2." + r.Reference.value[len("ce1.1."):] },
		"malformed reference":    func(r *CaptchaEvidenceRecord) { r.Reference.value = "re1." + r.Reference.value[len("ce1."):] },
		"forged signature":       func(r *CaptchaEvidenceRecord) { r.Reference.value = flipSignature(r.Reference.value) },
	} {
		forged := record
		forge(&forged)
		answer = func(i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
			return CaptchaEvidenceExecution{state: &captchaEvidenceExecutionState{intent: i, outcome: EvidenceCommitted, record: forged}}, nil
		}
		if got, err := recovering.Recover(context.Background(), mine); got.Outcome != EvidenceUnknown || !errors.Is(err, ErrInvalidEvidenceExecution) {
			t.Error("record with a forged", name, "recovered", got.Outcome, err)
		}
	}
}

// Issue refuses an unusable clock before verification. A sub-microsecond
// issuer time issues at the rounded time, and a provider fact expiring
// before the rounded preparation time denies.
func TestCaptchaEvidenceIssueTimeEdges(t *testing.T) {
	base := testContext().Now
	rows := []struct {
		name      string
		clock     time.Duration
		expiresIn time.Duration
		invalid   bool
		committed bool
	}{
		{"unusable clock", 0, 2 * time.Minute, true, false},
		{"sub-microsecond time", time.Nanosecond, 2 * time.Minute, false, true},
		{"expiry before rounded preparation", 500 * time.Nanosecond, 900 * time.Nanosecond, false, false},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			now := base.Add(row.clock)
			issueAt := base.Add(time.Microsecond)
			executed := false
			config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing, execute: func(_ context.Context, i CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
				executed = true
				r, err := i.Materialize(issueAt)
				if err != nil {
					return CaptchaEvidenceExecution{}, err
				}
				return NewCaptchaEvidenceExecution(i.Intent(), EvidenceCommitted, r)
			}})
			verify := config.Verify
			config.Verify = func(ctx context.Context, r CaptchaVerificationRequest) (CaptchaObservation, error) {
				f, err := verify(ctx, r)
				f.ChallengeTime, f.ObservedAt, f.ExpiresAt = base, base, base.Add(row.expiresIn)
				return f, err
			}
			if row.invalid {
				config.Clock = func() time.Time { return time.Time{} }
			}
			issuer, err := NewCaptchaEvidenceIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			intent, err := issuer.Prepare(captchaRequest(t), []byte("synthetic-token"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := issuer.Issue(context.Background(), intent, []byte("synthetic-token"))
			switch {
			case row.invalid:
				if got != (CaptchaEvidenceResult{}) || !errors.Is(err, ErrInvalidContext) || executed {
					t.Fatal("issued with an unusable clock", err)
				}
			case row.committed:
				if err != nil || got.Outcome != EvidenceCommitted || !got.Evidence.IssuedAt.Equal(issueAt) {
					t.Fatal("sub-microsecond preparation did not issue at the rounded time", got.Outcome, err)
				}
			default:
				if got.Outcome != EvidenceDenied || executed {
					t.Fatal("a fact expiring before preparation issued", got.Outcome, err)
				}
			}
		})
	}
}

// When the executor commits a record other than the one prepared, Issue
// reconciles through the primary: a failed resolution is unavailable, and a
// resolution that no longer finds a commit is refused as invalid; both stay
// unknown.
func TestCaptchaEvidenceIssueReconcilesASubstitutedCommit(t *testing.T) {
	_, _, _, substitute := committedCaptcha(t)
	type row struct {
		resolve func(CaptchaEvidenceIntent, int) (CaptchaEvidenceExecution, error)
		want    error
	}
	for name, r := range map[string]row{
		"failed resolution": {func(i CaptchaEvidenceIntent, calls int) (CaptchaEvidenceExecution, error) {
			if calls == 1 {
				return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
			}
			return CaptchaEvidenceExecution{}, errors.New("primary unavailable")
		}, ErrEvidenceUnavailable},
		"commit no longer found": {func(i CaptchaEvidenceIntent, _ int) (CaptchaEvidenceExecution, error) {
			return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
		}, ErrInvalidEvidenceExecution},
	} {
		t.Run(name, func(t *testing.T) {
			now := testContext().Now
			calls := 0
			config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
				calls++
				return r.resolve(i, calls)
			}, execute: func(_ context.Context, i CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
				return CaptchaEvidenceExecution{state: &captchaEvidenceExecutionState{intent: i.Intent(), outcome: EvidenceCommitted, record: substitute}}, nil
			}})
			issuer, err := NewCaptchaEvidenceIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			intent, err := issuer.Prepare(captchaRequest(t), []byte("synthetic-token"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := issuer.Issue(context.Background(), intent, []byte("synthetic-token"))
			if got.Outcome != EvidenceUnknown || !errors.Is(err, r.want) || calls != 2 {
				t.Fatal("a substituted commit was not reconciled to unknown", got.Outcome, err, calls)
			}
		})
	}
}

// Hostnames are bounded lowercase DNS labels without edge hyphens, and an
// origin is printable ASCII first.
func TestCaptchaHostnameAndOriginSyntax(t *testing.T) {
	for _, host := range []string{"", "-edge.example", "edge-.example"} {
		if captchaHostname(host) {
			t.Error("hostname accepted", host)
		}
	}
	if captchaOrigin("https://example.com\x00") {
		t.Error("origin with a control byte accepted")
	}
}

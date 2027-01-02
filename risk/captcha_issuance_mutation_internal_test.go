package risk

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

// resignCaptcha re-signs a record under key after a row edits it, so only the
// edited field, not authenticity, can refuse it.
func resignCaptcha(i CaptchaEvidenceIntent, key EvidenceKey, r CaptchaEvidenceRecord) CaptchaEvidenceRecord {
	parts := strings.Split(r.Reference.value, ".")
	sig := captchaSignature(key, r, parts[2])
	r.Reference.value = strings.Join([]string{parts[0], parts[1], parts[2], base64.RawURLEncoding.EncodeToString(sig[:])}, ".")
	r.EvidenceDigest = evidenceMAC(key.digest, "identity-captcha-lookup-v1", []string{i.state.request.Flow.state.input.Tenant, r.Reference.value})
	return r
}

// Issuer construction bounds are inclusive at their limits.
func TestCaptchaIssuerConstructionBoundsAreExact(t *testing.T) {
	now := testContext().Now
	hosts := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "h" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example"
		}
		return out
	}
	origins := func(n int) []string {
		out := make([]string, n)
		for i, h := range hosts(n) {
			out[i] = "https://" + h
		}
		return out
	}
	keys := func(n int) []EvidenceKey {
		out := make([]EvidenceKey, n)
		for i := range out {
			out[i] = EvidenceKey{version: uint32(i + 1), signing: [32]byte{byte(2*i + 1)}, digest: [32]byte{byte(2*i + 2)}}
		}
		return out
	}
	rows := []struct {
		name  string
		edit  func(*CaptchaEvidenceIssuerConfig)
		valid bool
	}{
		{"lifetime at 1s", func(c *CaptchaEvidenceIssuerConfig) { c.Lifetime = time.Second }, true},
		{"timeout at 15s", func(c *CaptchaEvidenceIssuerConfig) { c.Timeout = 15 * time.Second }, true},
		{"16 keys", func(c *CaptchaEvidenceIssuerConfig) { c.Keys = keys(16) }, true},
		{"17 keys", func(c *CaptchaEvidenceIssuerConfig) { c.Keys = keys(17) }, false},
		{"32 hostnames", func(c *CaptchaEvidenceIssuerConfig) { c.Hostnames = hosts(32) }, true},
		{"33 hostnames", func(c *CaptchaEvidenceIssuerConfig) { c.Hostnames = hosts(33) }, false},
		{"32 origins", func(c *CaptchaEvidenceIssuerConfig) { c.Capabilities.Origin, c.Origins = true, origins(32) }, true},
		{"33 origins", func(c *CaptchaEvidenceIssuerConfig) { c.Capabilities.Origin, c.Origins = true, origins(33) }, false},
		{"challenge age at 1s", func(c *CaptchaEvidenceIssuerConfig) { c.ChallengeMaxAge = time.Second }, true},
		{"challenge age at 5m", func(c *CaptchaEvidenceIssuerConfig) { c.ChallengeMaxAge = 5 * time.Minute }, true},
		{"challenge age past 5m", func(c *CaptchaEvidenceIssuerConfig) { c.ChallengeMaxAge = 5*time.Minute + 1 }, false},
		{"zero key version alone", func(c *CaptchaEvidenceIssuerConfig) {
			c.Keys = []EvidenceKey{{signing: [32]byte{1}, digest: [32]byte{2}}}
		}, false},
		{"zero signing alone", func(c *CaptchaEvidenceIssuerConfig) { c.Keys = []EvidenceKey{{version: 1, digest: [32]byte{2}}} }, false},
		{"zero digest alone", func(c *CaptchaEvidenceIssuerConfig) { c.Keys = []EvidenceKey{{version: 1, signing: [32]byte{1}}} }, false},
		{"signing reused as digest alone", func(c *CaptchaEvidenceIssuerConfig) {
			c.Keys = []EvidenceKey{{version: 1, signing: [32]byte{1}, digest: [32]byte{1}}}
		}, false},
		{"repeated version alone", func(c *CaptchaEvidenceIssuerConfig) {
			c.Keys = []EvidenceKey{{version: 1, signing: [32]byte{1}, digest: [32]byte{2}}, {version: 1, signing: [32]byte{3}, digest: [32]byte{4}}}
		}, false},
		{"repeated signing alone", func(c *CaptchaEvidenceIssuerConfig) {
			c.Keys = []EvidenceKey{{version: 1, signing: [32]byte{1}, digest: [32]byte{2}}, {version: 2, signing: [32]byte{1}, digest: [32]byte{4}}}
		}, false},
		{"repeated digest alone", func(c *CaptchaEvidenceIssuerConfig) {
			c.Keys = []EvidenceKey{{version: 1, signing: [32]byte{1}, digest: [32]byte{2}}, {version: 2, signing: [32]byte{3}, digest: [32]byte{2}}}
		}, false},
	}
	for _, row := range rows {
		c := captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing})
		row.edit(&c)
		if _, err := NewCaptchaEvidenceIssuer(c); (err == nil) != row.valid {
			t.Errorf("issuer with %s: err = %v, want valid %v", row.name, err, row.valid)
		}
	}
}

// The zero issuer prepares nothing even for a valid request, and verifier
// fields and proofs keep a score's full precision.
func TestCaptchaZeroPrepareAndScorePrecision(t *testing.T) {
	if _, err := (CaptchaEvidenceIssuer{}).Prepare(captchaRequest(t), []byte("synthetic-token")); !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Fatal("the zero issuer prepared a valid request", err)
	}
	now := testContext().Now
	a, b := captchaIssuerConfig(t, &now, captchaExecutor{}), captchaIssuerConfig(t, &now, captchaExecutor{})
	first, second := 0.55, 0.6
	a.ScoreThreshold, b.ScoreThreshold = &first, &second
	if strings.Join(captchaVerifierFields(a), "\x00") == strings.Join(captchaVerifierFields(b), "\x00") {
		t.Fatal("thresholds 0.55 and 0.6 produced the same verifier fields")
	}
	key := a.Keys[0]
	if captchaProof(key, CaptchaObservation{Score: first, ScoreAvailable: true}) == captchaProof(key, CaptchaObservation{Score: second, ScoreAvailable: true}) {
		t.Fatal("scores 0.55 and 0.6 produced the same proof")
	}
}

// A record is valid only when each time, lifetime, proof and hostname term
// holds; each edit alone, re-signed, is refused, and the exact lifetime limit
// is admitted.
func TestCaptchaRecordRefusesEachTermAlone(t *testing.T) {
	issuer, intent, issue, record := committedCaptcha(t)
	key := issuer.state.config.Keys[0]
	if !validCaptchaRecord(intent, resignCaptcha(intent, key, record)) {
		t.Fatal("fixture: the re-signed record was refused")
	}
	limit := issuer.state.config.Lifetime + captchaRecordLead
	rows := []struct {
		name  string
		edit  func(*CaptchaEvidenceRecord)
		valid bool
	}{
		{"lifetime at the limit", func(r *CaptchaEvidenceRecord) { r.ExpiresAt = r.IssuedAt.Add(limit) }, true},
		{"lifetime past the limit", func(r *CaptchaEvidenceRecord) { r.ExpiresAt = r.IssuedAt.Add(limit + time.Microsecond) }, false},
		{"expiry off the microsecond", func(r *CaptchaEvidenceRecord) { r.ExpiresAt = r.ExpiresAt.Add(time.Nanosecond) }, false},
		{"expiry at issue", func(r *CaptchaEvidenceRecord) { r.ExpiresAt = r.IssuedAt }, false},
		{"zero proof", func(r *CaptchaEvidenceRecord) { r.ProofDigest = [32]byte{} }, false},
		{"unconfigured hostname", func(r *CaptchaEvidenceRecord) { r.Hostname = "other.example" }, false},
	}
	for _, row := range rows {
		r := record
		row.edit(&r)
		if got := validCaptchaRecord(intent, resignCaptcha(intent, key, r)); got != row.valid {
			t.Errorf("record with %s: valid = %v, want %v", row.name, got, row.valid)
		}
	}
	restored, err := issuer.RestoreCaptchaIssue(issue.Prepared())
	if err != nil {
		t.Fatal(err)
	}
	native := restored.Intent()
	materialized, err := restored.Materialize(record.IssuedAt)
	if err != nil || !validCaptchaRecord(native, materialized) {
		t.Fatal("a native intent refused its own materialized record", err)
	}
	forged := materialized
	forged.Hostname = "other.example"
	if validCaptchaRecord(native, forged) {
		t.Fatal("a native intent accepted another record")
	}
	// A re-signed record that the signed-record checks alone would admit is
	// still refused by a native intent, which requires its exact candidate.
	earlier := materialized
	earlier.ExpiresAt = earlier.ExpiresAt.Add(-time.Microsecond)
	if validCaptchaRecord(native, resignCaptcha(intent, key, earlier)) {
		t.Fatal("a native intent accepted a re-signed record other than its candidate")
	}
	if validCaptchaRecord(CaptchaEvidenceIntent{}, record) {
		t.Fatal("the zero intent accepted a record")
	}
}

// Issue answers unknown for each failed resolution term alone: a resolver
// error, a cancelled resolution and a deadline reached while resolving.
func TestCaptchaIssueResolutionTermsAlone(t *testing.T) {
	rows := []struct {
		name string
		edit func(*CaptchaEvidenceIssuerConfig, context.CancelFunc)
	}{
		{"resolver error", func(c *CaptchaEvidenceIssuerConfig, _ context.CancelFunc) {
			c.Executor = captchaExecutor{resolve: func(context.Context, CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
				return CaptchaEvidenceExecution{}, errors.New("primary unavailable")
			}}
		}},
		{"cancelled resolution", func(c *CaptchaEvidenceIssuerConfig, cancel context.CancelFunc) {
			c.Executor = captchaExecutor{resolve: func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
				cancel()
				return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
			}}
		}},
		{"deadline while resolving", func(c *CaptchaEvidenceIssuerConfig, _ context.CancelFunc) {
			base := c.Clock()
			c.Clock = jumpingClock(base, 1, c.Timeout)
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			now := testContext().Now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing})
			row.edit(&c, cancel)
			issuer, err := NewCaptchaEvidenceIssuer(c)
			if err != nil {
				t.Fatal(err)
			}
			intent, err := issuer.Prepare(captchaRequest(t), []byte("synthetic-token"))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := issuer.Issue(ctx, intent, []byte("synthetic-token")); got != (CaptchaEvidenceResult{Outcome: EvidenceUnknown}) || !errors.Is(err, ErrEvidenceUnavailable) {
				t.Fatal("a failed resolution term was not unknown", got.Outcome, err)
			}
		})
	}
}

// After execution, an execution for another intent and a missing execution
// each answer unknown; reconciliation of a substituted commit refuses a
// resolution for another intent and one naming another committed record.
func TestCaptchaIssueExecutionAndReconciliationTermsAlone(t *testing.T) {
	_, _, _, substitute := committedCaptcha(t)
	_, _, _, other := committedCaptcha(t)
	_, foreign, _, _ := committedCaptcha(t)
	rows := []struct {
		name    string
		execute func(CaptchaEvidenceIssue) CaptchaEvidenceExecution
		resolve func(CaptchaEvidenceIntent, int) (CaptchaEvidenceExecution, error)
	}{
		{"execution for another intent", func(CaptchaEvidenceIssue) CaptchaEvidenceExecution {
			return CaptchaEvidenceExecution{state: &captchaEvidenceExecutionState{intent: foreign, outcome: EvidenceCommitted, record: substitute}}
		}, nil},
		{"missing execution", func(i CaptchaEvidenceIssue) CaptchaEvidenceExecution {
			return CaptchaEvidenceExecution{state: &captchaEvidenceExecutionState{intent: i.Intent(), outcome: EvidenceMissing}}
		}, nil},
		{"reconciliation for another intent", nil, func(i CaptchaEvidenceIntent, calls int) (CaptchaEvidenceExecution, error) {
			if calls == 1 {
				return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
			}
			return CaptchaEvidenceExecution{state: &captchaEvidenceExecutionState{intent: foreign, outcome: EvidenceCommitted, record: substitute}}, nil
		}},
		{"reconciliation naming another record", nil, func(i CaptchaEvidenceIntent, calls int) (CaptchaEvidenceExecution, error) {
			if calls == 1 {
				return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
			}
			return CaptchaEvidenceExecution{state: &captchaEvidenceExecutionState{intent: i, outcome: EvidenceCommitted, record: other}}, nil
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			now := testContext().Now
			calls := 0
			execute := row.execute
			if execute == nil {
				execute = func(i CaptchaEvidenceIssue) CaptchaEvidenceExecution {
					return CaptchaEvidenceExecution{state: &captchaEvidenceExecutionState{intent: i.Intent(), outcome: EvidenceCommitted, record: substitute}}
				}
			}
			resolve := row.resolve
			if resolve == nil {
				resolve = func(i CaptchaEvidenceIntent, _ int) (CaptchaEvidenceExecution, error) {
					return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
				}
			}
			c := captchaIssuerConfig(t, &now, captchaExecutor{resolve: func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
				calls++
				return resolve(i, calls)
			}, execute: func(_ context.Context, i CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
				return execute(i), nil
			}})
			issuer, err := NewCaptchaEvidenceIssuer(c)
			if err != nil {
				t.Fatal(err)
			}
			intent, err := issuer.Prepare(captchaRequest(t), []byte("synthetic-token"))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := issuer.Issue(context.Background(), intent, []byte("synthetic-token")); got != (CaptchaEvidenceResult{Outcome: EvidenceUnknown}) || !errors.Is(err, ErrInvalidEvidenceExecution) {
				t.Fatal("the execution term was not refused as unknown", got.Outcome, err)
			}
		})
	}
}

// Fact admission allows 32 reason codes, and an origin capability refuses a
// well-formed origin that is not configured.
func TestCaptchaAdmitFactsReasonBoundAndOrigin(t *testing.T) {
	now := testContext().Now
	c := captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing})
	c.Capabilities.Origin, c.Origins = true, []string{"https://example.com"}
	issuer, err := NewCaptchaEvidenceIssuer(c)
	if err != nil {
		t.Fatal(err)
	}
	request := captchaRequest(t)
	intent, err := issuer.Prepare(request, []byte("synthetic-token"))
	if err != nil {
		t.Fatal(err)
	}
	fact, err := c.Verify(context.Background(), CaptchaVerificationRequest{Flow: request.Flow, CommandID: request.CommandID})
	if err != nil {
		t.Fatal(err)
	}
	fact.Origin = CaptchaString{Available: true, Value: "https://example.com"}
	reasons := make([]string, 32)
	for i := range reasons {
		reasons[i] = "reason"
	}
	fact.ReasonCodes = reasons
	if _, refusal := issuer.admitFacts(intent, fact, now, now); refusal != captchaAdmitted {
		t.Fatal("32 reason codes were refused", refusal)
	}
	fact.ReasonCodes = append(reasons, "reason")
	if _, refusal := issuer.admitFacts(intent, fact, now, now); refusal != captchaFault {
		t.Fatal("33 reason codes were admitted", refusal)
	}
	fact.ReasonCodes = nil
	fact.Origin.Value = "https://other.example"
	if _, refusal := issuer.admitFacts(intent, fact, now, now); refusal != captchaDefinite {
		t.Fatal("an unconfigured origin was admitted", refusal)
	}
}

// The syntax helpers are inclusive at their limits and exclusive just past
// them, with exact character ranges.
func TestCaptchaSyntaxHelpersAreExact(t *testing.T) {
	if !captchaASCII("!", 1) || !captchaASCII("~~", 2) || captchaASCII("", 1) || captchaASCII("aa", 1) || captchaASCII(" ", 1) || captchaASCII("\x7f", 1) {
		t.Fatal("captchaASCII bounds are not exact")
	}
	if captchaField(CaptchaString{Value: "x"}, false, 8) {
		t.Fatal("an unsupported field carried a value")
	}
	for _, v := range []float64{0, 1} {
		if !captchaScore(v) {
			t.Fatal("a score at its limit was refused", v)
		}
	}
	for _, v := range []float64{math.NaN(), math.Inf(1), -0.1, 1.1} {
		if captchaScore(v) {
			t.Fatal("an invalid score was accepted", v)
		}
	}
	label63 := strings.Repeat("a", 63)
	host253 := strings.Join([]string{label63, label63, label63, strings.Repeat("b", 61)}, ".")
	for _, h := range []string{"az09-x.example", label63 + ".example", host253} {
		if !captchaHostname(h) {
			t.Fatal("a valid hostname was refused", h)
		}
	}
	for _, h := range []string{"", host253 + "c", strings.Repeat("a", 64) + ".example", "a..example", "A.example", "a_b.example", "a/b.example", "a:b.example"} {
		if captchaHostname(h) {
			t.Fatal("an invalid hostname was accepted", h)
		}
	}
	if !captchaOrigin("https://example.com:8443") {
		t.Fatal("a non-default port was refused")
	}
	for _, o := range []string{"https://example.com:", "https://example.com:0", "https://example.com:443", "https://example.com:08443", "https://example.com:70000"} {
		if captchaOrigin(o) {
			t.Fatal("an invalid origin was accepted", o)
		}
	}
}

package risk

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type captchaUseResolver interface {
	PrepareUse(context.Context, CaptchaEvidenceIntent, CaptchaEvidenceUseRequest) (CaptchaEvidenceUse, error)
}

func captchaResolvedUsePreparer(t *testing.T, issuer CaptchaEvidenceIssuer) captchaUseResolver {
	t.Helper()
	resolver, ok := any(issuer).(captchaUseResolver)
	if !ok {
		t.Fatal("core cannot prepare CAPTCHA use from committed original issuance")
	}
	return resolver
}

type captchaUseResolutionFixture struct {
	issuer   CaptchaEvidenceIssuer
	intent   CaptchaEvidenceIntent
	original CaptchaEvidenceIssue
	record   CaptchaEvidenceRecord
	consumer CaptchaEvidenceUseRequest
	now      time.Time
	resolve  func(context.Context, CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error)
	calls    int
}

// Real core issuance creates original custody; the double attests a native
// outcome only. These tests do not establish durable PostgreSQL commitment.
func newCaptchaUseResolutionFixture(t *testing.T) *captchaUseResolutionFixture {
	t.Helper()
	return newCaptchaUseResolutionFixtureForFlow(t, captchaFlowInput())
}

func newCaptchaUseResolutionFixtureForFlow(t *testing.T, input FlowContextInput) *captchaUseResolutionFixture {
	t.Helper()
	f := &captchaUseResolutionFixture{now: testContext().Now, resolve: captchaMissing}
	executor := captchaExecutor{
		resolve: func(ctx context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
			f.calls++
			if _, bounded := ctx.Deadline(); !bounded {
				t.Fatal("resolution lacks bounded context")
			}
			return f.resolve(ctx, i)
		},
		execute: func(_ context.Context, issue CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
			f.original = issue
			var err error
			f.record, err = issue.Materialize(f.now)
			if err != nil {
				t.Fatal(err)
			}
			return NewCaptchaEvidenceExecution(issue.Intent(), EvidenceCommitted, f.record)
		},
	}
	var err error
	f.issuer, err = NewCaptchaEvidenceIssuer(captchaIssuerConfig(t, &f.now, executor))
	if err != nil {
		t.Fatal(err)
	}
	request := captchaRequest(t)
	request.Flow, err = NewFlowContext(input)
	if err != nil {
		t.Fatal(err)
	}
	f.intent, err = f.issuer.Prepare(request, []byte("provider-token"))
	if err != nil {
		t.Fatal(err)
	}
	issued, err := f.issuer.Issue(t.Context(), f.intent, []byte("provider-token"))
	if err != nil || issued.Outcome != EvidenceCommitted {
		t.Fatal("owned issuance fixture failed", err)
	}
	f.resolve = func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
		return NewCaptchaEvidenceExecutionWithOriginal(i, f.record, f.original)
	}
	f.calls = 0
	f.issuer.state.config.Executor = captchaExecutor{
		resolve: executor.resolve,
		execute: func(context.Context, CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
			t.Fatal("use preparation attempted fresh issuance")
			return CaptchaEvidenceExecution{}, nil
		},
	}
	f.issuer.state.config.Verify = func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
		t.Fatal("use preparation verified provider")
		return CaptchaObservation{}, nil
	}
	f.consumer = CaptchaEvidenceUseRequest{CommandID: "AgICAgICAgICAgICAgICAg", Actor: "consumer", Flow: request.Flow, Reference: f.record.Reference}
	if input.Kind == FlowAdministrator {
		f.consumer.Actor = input.Actor
	}
	return f
}

func TestCaptchaPrepareUsePreservesAdministratorActor(t *testing.T) {
	input := captchaFlowInput()
	input.Kind, input.Subject, input.AnonymousFlow, input.PreAuthTransaction, input.Actor = FlowAdministrator, "user", "", "", "administrator"
	f := newCaptchaUseResolutionFixtureForFlow(t, input)
	resolver := captchaResolvedUsePreparer(t, f.issuer)
	use, err := resolver.PrepareUse(t.Context(), f.intent, f.consumer)
	if err != nil || use.Validate(f.consumer, f.now) != nil || use.Prepared().Original.Binding.Replay.Flow.Actor != input.Actor || use.Prepared().ConsumerActor != input.Actor {
		t.Fatal("administrator original actor or consuming actor was lost", err)
	}
	f.calls = 0
	consumer := f.consumer
	consumer.Actor = "other-administrator"
	use, err = resolver.PrepareUse(t.Context(), f.intent, consumer)
	if err == nil || use != (CaptchaEvidenceUse{}) || f.calls != 0 {
		t.Fatal("different administrator reached native resolution or acquired custody", err)
	}
}

func TestCaptchaPrepareUseResolvesCommittedOriginal(t *testing.T) {
	f := newCaptchaUseResolutionFixture(t)
	f.now = f.record.ExpiresAt.Add(-time.Microsecond)
	use, err := captchaResolvedUsePreparer(t, f.issuer).PrepareUse(t.Context(), f.intent, f.consumer)
	if err != nil || f.calls != 1 || use.Validate(f.consumer, f.now) != nil {
		t.Fatal("committed original could not prepare authenticated use", err)
	}
	p := use.Prepared()
	if !reflect.DeepEqual(p.Original, f.original.Prepared()) || p.ConsumerCommandID != f.consumer.CommandID || p.ConsumerActor != f.consumer.Actor || p.EvidenceDigest != f.record.EvidenceDigest || p.IssuedAt != f.record.IssuedAt || p.ExpiresAt != f.record.ExpiresAt || p.CheckedAt != f.now {
		t.Fatal("resolution changed original custody or renewed freshness")
	}
	if use.Validate(f.consumer, f.record.ExpiresAt) == nil {
		t.Fatal("original exclusive expiry was renewed")
	}
	if _, err := use.MarshalJSON(); !errors.Is(err, ErrSensitiveSerialization) || strings.Contains(fmt.Sprintf("%#v", use), f.record.Reference.Reveal()) {
		t.Fatal("prepared use disclosed bearer or native custody")
	}
}

func TestCaptchaExecutionWithOriginalAuthenticatesExactMaterializedShape(t *testing.T) {
	f := newCaptchaUseResolutionFixture(t)
	if _, err := NewCaptchaEvidenceExecutionWithOriginal(f.intent, f.record, f.original); err != nil {
		t.Fatal("exact original rejected", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*captchaEvidenceIssueState)
	}{
		{"nonce", func(s *captchaEvidenceIssueState) { s.nonce[0] ^= 1 }},
		{"proof", func(s *captchaEvidenceIssueState) { s.proof[0] ^= 1 }},
		{"hostname", func(s *captchaEvidenceIssueState) { s.hostname = "other.example" }},
		{"expiry", func(s *captchaEvidenceIssueState) { s.expiresAt = s.expiresAt.Add(-time.Microsecond) }},
		{"prepared-after-issue", func(s *captchaEvidenceIssueState) {
			s.preparedAt = f.record.IssuedAt.Add(identity.MaximumStampLead + time.Microsecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := *f.original.state
			tc.change(&changed)
			execution, err := NewCaptchaEvidenceExecutionWithOriginal(f.intent, f.record, CaptchaEvidenceIssue{state: &changed})
			if !errors.Is(err, ErrInvalidEvidenceExecution) || execution != (CaptchaEvidenceExecution{}) {
				t.Fatal("different issue authenticated committed record", err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*CaptchaEvidenceRecord)
	}{
		{"intent", func(r *CaptchaEvidenceRecord) { r.IntentDigest[0] ^= 1 }},
		{"proof", func(r *CaptchaEvidenceRecord) { r.ProofDigest[0] ^= 1 }},
		{"lookup", func(r *CaptchaEvidenceRecord) { r.EvidenceDigest[0] ^= 1 }},
		{"hostname", func(r *CaptchaEvidenceRecord) { r.Hostname = "other.example" }},
		{"expiry", func(r *CaptchaEvidenceRecord) { r.ExpiresAt = r.ExpiresAt.Add(-time.Microsecond) }},
		{"issue-time", func(r *CaptchaEvidenceRecord) { r.IssuedAt = r.IssuedAt.Add(time.Microsecond) }},
		{"key-version", func(r *CaptchaEvidenceRecord) { r.KeyVersion++ }},
		{"reference", func(r *CaptchaEvidenceRecord) { r.Reference = CaptchaEvidenceRef{} }},
	} {
		t.Run("record-"+tc.name, func(t *testing.T) {
			changed := f.record
			tc.change(&changed)
			execution, err := NewCaptchaEvidenceExecutionWithOriginal(f.intent, changed, f.original)
			if !errors.Is(err, ErrInvalidEvidenceExecution) || execution != (CaptchaEvidenceExecution{}) {
				t.Fatal("changed materialized record authenticated", err)
			}
		})
	}
	for _, tc := range []struct {
		intent CaptchaEvidenceIntent
		issue  CaptchaEvidenceIssue
	}{
		{CaptchaEvidenceIntent{}, f.original},
		{f.intent, CaptchaEvidenceIssue{}},
	} {
		if execution, err := NewCaptchaEvidenceExecutionWithOriginal(tc.intent, f.record, tc.issue); !errors.Is(err, ErrInvalidEvidenceExecution) || execution != (CaptchaEvidenceExecution{}) {
			t.Fatal("zero custody authenticated", err)
		}
	}
}

func TestCaptchaPrepareUseRequiresOriginalButPreservesLegacyRecovery(t *testing.T) {
	f := newCaptchaUseResolutionFixture(t)
	f.resolve = func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
		return NewCaptchaEvidenceExecution(i, EvidenceCommitted, f.record)
	}
	use, err := captchaResolvedUsePreparer(t, f.issuer).PrepareUse(t.Context(), f.intent, f.consumer)
	if err == nil || use != (CaptchaEvidenceUse{}) {
		t.Fatal("legacy committed record without original became usable")
	}
	f.now = f.record.ExpiresAt
	recovered, err := f.issuer.Recover(t.Context(), f.intent)
	if err != nil || recovered.Outcome != EvidenceCommitted || recovered.Evidence.Reference != f.record.Reference || recovered.Evidence.ExpiresAt != f.record.ExpiresAt {
		t.Fatal("legacy historical recovery lost", err)
	}
	if _, err := NewCaptchaEvidenceExecutionWithOriginal(f.intent, f.record, f.original); err != nil {
		t.Fatal("historical original authentication read or renewed clock", err)
	}
}

func TestCaptchaPrepareUseRejectsNoncommittedAndForeignResolution(t *testing.T) {
	for _, outcome := range []EvidenceOutcome{EvidenceMissing, EvidenceDenied, EvidenceFailed, EvidenceUnknown} {
		t.Run(fmt.Sprint(outcome), func(t *testing.T) {
			f := newCaptchaUseResolutionFixture(t)
			f.resolve = func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
				return NewCaptchaEvidenceExecution(i, outcome, CaptchaEvidenceRecord{})
			}
			use, err := captchaResolvedUsePreparer(t, f.issuer).PrepareUse(t.Context(), f.intent, f.consumer)
			if !errors.Is(err, ErrEvidenceUnavailable) || use != (CaptchaEvidenceUse{}) || f.calls != 1 {
				t.Fatal("noncommitted resolution became usable or distinguishable", err)
			}
		})
	}
	for _, mode := range []string{"zero", "foreign-intent", "diagnostic", "panic", "corrupt-original"} {
		t.Run(mode, func(t *testing.T) {
			f := newCaptchaUseResolutionFixture(t)
			f.resolve = func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
				switch mode {
				case "zero":
					return CaptchaEvidenceExecution{}, nil
				case "foreign-intent":
					other, err := f.issuer.Prepare(captchaRequest(t), []byte("provider-token"))
					if err != nil {
						t.Fatal(err)
					}
					return NewCaptchaEvidenceExecutionWithOriginal(other, f.record, f.original)
				case "diagnostic":
					return CaptchaEvidenceExecution{}, errors.New("private native diagnostic")
				case "panic":
					panic("private native diagnostic")
				default:
					changed := *f.original.state
					changed.proof[0] ^= 1
					return NewCaptchaEvidenceExecutionWithOriginal(i, f.record, CaptchaEvidenceIssue{state: &changed})
				}
			}
			use, err := captchaResolvedUsePreparer(t, f.issuer).PrepareUse(t.Context(), f.intent, f.consumer)
			if err == nil || use != (CaptchaEvidenceUse{}) || strings.Contains(err.Error(), "private native diagnostic") {
				t.Fatal("foreign or failed resolution returned custody or diagnostics", err)
			}
		})
	}
}

func TestCaptchaPrepareUseRejectsChangedConsumerAndBearer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*CaptchaEvidenceUseRequest, *captchaUseResolutionFixture)
	}{
		{"same-command", func(r *CaptchaEvidenceUseRequest, f *captchaUseResolutionFixture) {
			r.CommandID = f.intent.state.request.CommandID
		}},
		{"missing-command", func(r *CaptchaEvidenceUseRequest, _ *captchaUseResolutionFixture) { r.CommandID = "" }},
		{"missing-actor", func(r *CaptchaEvidenceUseRequest, _ *captchaUseResolutionFixture) { r.Actor = "" }},
		{"missing-reference", func(r *CaptchaEvidenceUseRequest, _ *captchaUseResolutionFixture) { r.Reference = CaptchaEvidenceRef{} }},
		{"foreign-flow", func(r *CaptchaEvidenceUseRequest, _ *captchaUseResolutionFixture) {
			in := captchaFlowInput()
			in.ChallengeID += "-other"
			var err error
			r.Flow, err = NewFlowContext(in)
			if err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCaptchaUseResolutionFixture(t)
			consumer := f.consumer
			tc.change(&consumer, f)
			use, err := captchaResolvedUsePreparer(t, f.issuer).PrepareUse(t.Context(), f.intent, consumer)
			if err == nil || use != (CaptchaEvidenceUse{}) || f.calls != 0 {
				t.Fatal("invalid consumer reached native resolution or obtained custody", err)
			}
		})
	}
	f := newCaptchaUseResolutionFixture(t)
	parts := strings.Split(f.record.Reference.Reveal(), ".")
	mac, err := base64.RawURLEncoding.Strict().DecodeString(parts[3])
	if err != nil {
		t.Fatal(err)
	}
	mac[0] ^= 1
	parts[3] = base64.RawURLEncoding.EncodeToString(mac)
	consumer := f.consumer
	consumer.Reference, err = ParseCaptchaEvidenceRef(strings.Join(parts, "."))
	if err != nil {
		t.Fatal("canonical foreign bearer fixture failed", err)
	}
	use, err := captchaResolvedUsePreparer(t, f.issuer).PrepareUse(t.Context(), f.intent, consumer)
	if err == nil || use != (CaptchaEvidenceUse{}) || f.calls != 1 {
		t.Fatal("different canonical bearer authenticated", err)
	}
}

func TestCaptchaPrepareUseRejectsChangedOriginalIntent(t *testing.T) {
	for _, mode := range []string{"command", "flow", "token", "foreign-issuer", "zero-intent"} {
		t.Run(mode, func(t *testing.T) {
			f := newCaptchaUseResolutionFixture(t)
			request := captchaRequest(t)
			token := []byte("provider-token")
			issuer := f.issuer
			switch mode {
			case "command":
				request.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
			case "flow":
				in := captchaFlowInput()
				in.AnonymousFlow += "-other"
				var err error
				request.Flow, err = NewFlowContext(in)
				if err != nil {
					t.Fatal(err)
				}
			case "token":
				token = []byte("different-provider-token")
			case "foreign-issuer":
				var err error
				issuer, err = NewCaptchaEvidenceIssuer(captchaIssuerConfig(t, &f.now, captchaExecutor{resolve: captchaMissing}))
				if err != nil {
					t.Fatal(err)
				}
			}
			intent, err := issuer.Prepare(request, token)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "zero-intent" {
				intent = CaptchaEvidenceIntent{}
			}
			use, err := captchaResolvedUsePreparer(t, f.issuer).PrepareUse(t.Context(), intent, f.consumer)
			if err == nil || use != (CaptchaEvidenceUse{}) {
				t.Fatal("changed original intent authenticated stored custody", err)
			}
		})
	}
}

func TestCaptchaPrepareUsePreservesCancellationAndOuterBudget(t *testing.T) {
	for _, mode := range []string{"canceled-before", "canceled-after", "deadline", "late-resolve", "backward-clock", "expired", "clock-panic", "outer-budget", "expiry-after-precheck"} {
		t.Run(mode, func(t *testing.T) {
			f := newCaptchaUseResolutionFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			base := f.now
			if mode == "canceled-before" {
				cancel()
			}
			if mode == "clock-panic" {
				f.issuer.state.config.Clock = func() time.Time { panic("private clock diagnostic") }
			}
			if mode == "outer-budget" || mode == "expiry-after-precheck" {
				times := []time.Time{base, base.Add(4 * time.Second), base.Add(4 * time.Second), base.Add(5*time.Second - time.Nanosecond), base.Add(5 * time.Second)}
				if mode == "expiry-after-precheck" {
					end := f.record.ExpiresAt
					times = []time.Time{end.Add(-2 * time.Microsecond), end.Add(-2 * time.Microsecond), end.Add(-2 * time.Microsecond), end.Add(-time.Microsecond), end}
				}
				call := 0
				f.issuer.state.config.Clock = func() time.Time {
					at := times[min(call, len(times)-1)]
					call++
					return at
				}
			}
			f.resolve = func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
				switch mode {
				case "canceled-after":
					cancel()
				case "deadline":
					return CaptchaEvidenceExecution{}, context.DeadlineExceeded
				case "late-resolve":
					f.now = base.Add(5 * time.Second)
				case "backward-clock":
					f.now = base.Add(-time.Microsecond)
				case "expired":
					f.now = f.record.ExpiresAt
				}
				return NewCaptchaEvidenceExecutionWithOriginal(i, f.record, f.original)
			}
			use, err := captchaResolvedUsePreparer(t, f.issuer).PrepareUse(ctx, f.intent, f.consumer)
			if err == nil || use != (CaptchaEvidenceUse{}) || strings.Contains(err.Error(), "private clock diagnostic") {
				t.Fatal("canceled, late or expired lookup returned usable custody", err)
			}
			if strings.HasPrefix(mode, "canceled-") && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation identity lost", err)
			}
			if mode == "canceled-before" && f.calls != 0 {
				t.Fatal("canceled request reached native executor")
			}
		})
	}
	f := newCaptchaUseResolutionFixture(t)
	for _, tc := range []struct {
		issuer CaptchaEvidenceIssuer
		ctx    context.Context
	}{
		{f.issuer, nil}, {CaptchaEvidenceIssuer{}, t.Context()},
	} {
		use, err := captchaResolvedUsePreparer(t, tc.issuer).PrepareUse(tc.ctx, f.intent, f.consumer)
		if err == nil || use != (CaptchaEvidenceUse{}) {
			t.Fatal("nil context or zero issuer returned custody", err)
		}
	}
}

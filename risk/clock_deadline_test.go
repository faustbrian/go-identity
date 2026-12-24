package risk

import (
	"bytes"
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Each not-before check compares a time with the clock that stamped it. These
// tests put the reading clock 100ms behind a stamp another clock wrote
// (admitted), beyond identity.MaximumStampLead (denied), and at the deadline
// (denied).

func TestAdmissionCheckAtTrailsEvaluatorPrepareTime(t *testing.T) {
	c, request, result, _, _, now, _ := authenticationCustodyFixture(t)
	a, err := c.Prepare(context.Background(), result, request.Context, request.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CheckAt(context.Background(), now.Add(-100*time.Millisecond)); err != nil {
		t.Fatal("database time 100ms behind the evaluator prepare time denied", err)
	}
	for _, at := range []time.Time{now.Add(-identity.MaximumStampLead - time.Nanosecond), now.Add(30 * time.Second)} {
		if err := a.CheckAt(context.Background(), at); err == nil {
			t.Fatal("database time beyond the stamp lead or at expiry admitted", at)
		}
	}
}

func TestCommandCounterValidateTrailsApplicationPreparedAt(t *testing.T) {
	key, _ := NewCounterDigestKey(1, bytes.Repeat([]byte{1}, 32))
	p, _ := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: testPolicy(t), Keys: []CounterDigestKey{key}})
	now := testContext().Now.UTC().Truncate(time.Microsecond)
	scope := Context{Tenant: "tenant", Operation: "identity.admin.user-ban", Attempt: "attempt"}
	subject := Subject{Actor: "actor", Resource: "target", Network: "192.0.2.1"}
	command, err := p.Prepare(scope, subject, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(command, scope, subject, now.Add(-100*time.Millisecond)); err != nil {
		t.Fatal("database time 100ms behind application PreparedAt denied", err)
	}
	for _, at := range []time.Time{now.Add(-identity.MaximumStampLead - time.Microsecond), now.Add(15 * time.Minute)} {
		if p.Validate(command, scope, subject, at) == nil {
			t.Fatal("database time beyond the stamp lead or at expiry admitted", at)
		}
	}
}

func TestCaptchaMaterializeTrailsApplicationPreparedAt(t *testing.T) {
	c, p, _ := captchaNativeFixture(t, captchaFlowInput())
	issue, err := c.Keys[0].RestoreCaptchaIssue(p)
	if err != nil {
		t.Fatal(err)
	}
	issued := p.PreparedAt.Add(-100 * time.Millisecond)
	r, err := issue.Materialize(issued)
	if err != nil || !r.IssuedAt.Equal(issued) || r.ExpiresAt != p.ExpiresAt {
		t.Fatal("database time 100ms behind application preparedAt denied or restamped", err)
	}
	for _, at := range []time.Time{p.PreparedAt.Add(-identity.MaximumStampLead - time.Microsecond), p.ExpiresAt} {
		if _, err := issue.Materialize(at); err == nil {
			t.Fatal("database time beyond the stamp lead or at expiry admitted", at)
		}
	}
}

func TestCaptchaUseAcrossApplicationAndDatabaseClocks(t *testing.T) {
	c, original, record := captchaNativeFixture(t, captchaFlowInput())
	flow, err := NewFlowContext(captchaFlowInput())
	if err != nil {
		t.Fatal(err)
	}
	request := CaptchaEvidenceUseRequest{CommandID: "AgICAgICAgICAgICAgICAg", Actor: "consumer", Flow: flow, Reference: record.Reference}
	precheck := func(app time.Time) (CaptchaEvidenceUse, error) {
		config := c
		config.Clock = func() time.Time { return app }
		issuer, err := NewCaptchaEvidenceIssuer(config)
		if err != nil {
			t.Fatal(err)
		}
		issue, err := issuer.RestoreCaptchaIssue(original)
		if err != nil {
			t.Fatal(err)
		}
		return issuer.PrecheckUse(context.Background(), issue, request, record)
	}
	// REVERSE: the application clock reads a database-stamped IssuedAt.
	use, err := precheck(record.IssuedAt.Add(-100 * time.Millisecond))
	if err != nil {
		t.Fatal("application clock 100ms behind database IssuedAt denied", err)
	}
	for _, app := range []time.Time{record.IssuedAt.Add(-identity.MaximumStampLead - time.Microsecond), record.ExpiresAt} {
		if _, err := precheck(app); err == nil {
			t.Fatal("application clock beyond the stamp lead or at expiry admitted", app)
		}
	}
	_ = use
}

func TestCaptchaUseClaimValidateTrailsApplicationCheckedAt(t *testing.T) {
	c, original, record := captchaNativeFixture(t, captchaFlowInput())
	flow, err := NewFlowContext(captchaFlowInput())
	if err != nil {
		t.Fatal(err)
	}
	request := CaptchaEvidenceUseRequest{CommandID: "AgICAgICAgICAgICAgICAg", Actor: "consumer", Flow: flow, Reference: record.Reference}
	config := c
	checked := record.IssuedAt.Add(time.Second)
	config.Clock = func() time.Time { return checked }
	issuer, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	issue, err := issuer.RestoreCaptchaIssue(original)
	if err != nil {
		t.Fatal(err)
	}
	use, err := issuer.PrecheckUse(context.Background(), issue, request, record)
	if err != nil {
		t.Fatal(err)
	}
	// MIXED-AHEAD: database time reads the application-stamped CheckedAt.
	claim, err := c.Keys[0].RestoreCaptchaUse(use.Prepared())
	if err != nil {
		t.Fatal(err)
	}
	if err := claim.Validate(checked.Add(-100 * time.Millisecond)); err != nil {
		t.Fatal("database time 100ms behind application CheckedAt denied", err)
	}
	for _, at := range []time.Time{checked.Add(-identity.MaximumStampLead - time.Nanosecond), record.ExpiresAt} {
		if claim.Validate(at) == nil {
			t.Fatal("database time beyond the stamp lead or at expiry admitted", at)
		}
	}
}

func TestCounterMutateTrailsStoreStampedSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lead  time.Duration
		clean bool
	}{
		{"store 100ms ahead", 100 * time.Millisecond, true},
		{"store beyond the stamp lead", identity.MaximumStampLead + time.Nanosecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := testContext().Now
			key, err := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
			if err != nil {
				t.Fatal(err)
			}
			c, err := NewCounterCoordinator(CounterCoordinatorConfig{
				Policy: testPolicy(t), Keys: []CounterDigestKey{key}, Clock: func() time.Time { return now }, Timeout: time.Second,
				Store: counterStoreFunc(func(_ context.Context, command CounterCommand) (CounterResult, error) {
					snapshot := snapshotFor(command, 1)
					for i := range snapshot {
						snapshot[i].ObservedAt = now.Add(tc.lead)
						snapshot[i].WindowStartedAt = now.Add(tc.lead)
					}
					return NewCounterResult(command, CounterCommitted, snapshot)
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			command, err := c.Prepare(testContext(), counterSubject(), BeforeCredential)
			if err != nil {
				t.Fatal(err)
			}
			result, err := c.Mutate(context.Background(), command)
			if err != nil || result.Outcome != CounterCommitted {
				t.Fatal("mutation lost its commit", err)
			}
			if clean := result.Signal.State == SignalClean; clean != tc.clean {
				t.Fatalf("signal %v, want clean=%v", result.Signal.State, tc.clean)
			}
		})
	}
}

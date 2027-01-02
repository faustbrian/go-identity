package risk

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

// commandFlowInput is a pre-auth flow whose identifiers are command-shaped,
// as a security event requires.
func commandFlowInput() FlowContextInput {
	f := captchaFlowInput()
	command := "AQEBAQEBAQEBAQEBAQEBAQ"
	f.Tenant, f.AnonymousFlow, f.PreAuthTransaction, f.ChallengeID = command, command, command, command
	return f
}

// observedCaptchaFixture builds an observed Turnstile issuer over an audit
// sink, one prepared intent and the solved fact its provider double returns.
func observedCaptchaFixture(t *testing.T, flowInput FlowContextInput) (*ObservedCaptchaEvidenceIssuer, CaptchaEvidenceIntent, CaptchaObservation) {
	t.Helper()
	now := testContext().Now
	config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
		return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
	}, execute: func(_ context.Context, issue CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
		record, err := issue.Materialize(now)
		if err != nil {
			return CaptchaEvidenceExecution{}, err
		}
		return NewCaptchaEvidenceExecution(issue.Intent(), EvidenceCommitted, record)
	}})
	issuer, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := NewObservedCaptchaEvidenceIssuer(issuer, CaptchaObservationConfig{Delivery: audit.RecorderConfig{Sink: &captchaAuditSink{}, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second, OnLoss: func(context.Context, *CaptchaAuditError) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := NewFlowContext(flowInput)
	if err != nil {
		t.Fatal(err)
	}
	command := "AQEBAQEBAQEBAQEBAQEBAQ"
	intent, err := issuer.Prepare(CaptchaEvidenceRequest{CommandID: command, Flow: flow}, []byte("synthetic-token"))
	if err != nil {
		t.Fatal(err)
	}
	fact, err := config.Verify(context.Background(), CaptchaVerificationRequest{Flow: flow, CommandID: command})
	if err != nil {
		t.Fatal(err)
	}
	return observed, intent, fact
}

// Each provider outcome and each verification cause maps to exactly one
// audited action, outcome, reason and provider result.
func TestObservedCaptchaClassifiesEveryOutcome(t *testing.T) {
	o, intent, solved := observedCaptchaFixture(t, captchaFlowInput())
	reject := identity.SecurityCaptchaReject
	type want struct {
		action  identity.SecurityAction
		outcome audit.Outcome
		reason  identity.SecurityReason
		result  identity.SecurityProviderResult
	}
	rows := []struct {
		name  string
		edit  func(*CaptchaObservation)
		cause error
		want  want
	}{
		{"deadline", nil, context.DeadlineExceeded, want{reject, audit.OutcomeFailed, identity.SecurityTimeout, identity.SecurityProviderResultTimeout}},
		{"unavailable", func(f *CaptchaObservation) { f.Outcome = CaptchaUnavailable }, nil, want{reject, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderResultUnavailable}},
		{"unsupported", func(f *CaptchaObservation) { f.Outcome = CaptchaUnsupported }, nil, want{reject, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderResultUnavailable}},
		{"malformed", func(f *CaptchaObservation) { f.Outcome = CaptchaMalformed }, nil, want{reject, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderMalformed}},
		{"throttled", func(f *CaptchaObservation) { f.Outcome = CaptchaThrottled }, nil, want{reject, audit.OutcomeDenied, identity.SecurityRateLimited, identity.SecurityProviderThrottled}},
		{"cancelled outcome", func(f *CaptchaObservation) { f.Outcome = CaptchaCancelled }, nil, want{reject, audit.OutcomeFailed, identity.SecurityCancelled, identity.SecurityProviderResultUnavailable}},
		{"ambiguous", func(f *CaptchaObservation) { f.Outcome = CaptchaAmbiguous }, nil, want{reject, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderAmbiguous}},
		{"unknown outcome", func(f *CaptchaObservation) { f.Outcome = CaptchaOutcome(250) }, nil, want{reject, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderMalformed}},
		{"solved with a foreign site", func(f *CaptchaObservation) { f.Site = "other" }, nil, want{identity.SecurityCaptchaBindingMismatch, audit.OutcomeDenied, identity.SecurityProviderDenied, identity.SecurityProviderBindingMismatch}},
		{"solved but refused by the issuer", nil, nil, want{reject, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderMalformed}},
	}
	for _, row := range rows {
		fact := solved
		if row.edit != nil {
			row.edit(&fact)
		}
		action, outcome, reason, result := o.classify(intent, fact, row.cause)
		if (want{action, outcome, reason, result}) != row.want {
			t.Errorf("%s classified as %v %v %v %v", row.name, action, outcome, reason, result)
		}
	}
}

// A solved fact matches the intent only on its exact flow, command, provider
// profile, hostname, origin and action.
func TestObservedCaptchaBindingRequiresEveryBoundField(t *testing.T) {
	o, intent, solved := observedCaptchaFixture(t, captchaFlowInput())
	if !o.bindingMatches(intent, solved) {
		t.Fatal("the issued fact did not match its own intent")
	}
	rows := map[string]func(*ObservedCaptchaEvidenceIssuer, *CaptchaObservation){
		"flow":     func(_ *ObservedCaptchaEvidenceIssuer, f *CaptchaObservation) { f.Flow = FlowContext{} },
		"command":  func(_ *ObservedCaptchaEvidenceIssuer, f *CaptchaObservation) { f.CommandID = "AgICAgICAgICAgICAgICAg" },
		"tier":     func(_ *ObservedCaptchaEvidenceIssuer, f *CaptchaObservation) { f.Tier = "other" },
		"hostname": func(_ *ObservedCaptchaEvidenceIssuer, f *CaptchaObservation) { f.Hostname.Value = "other.example" },
		"origin": func(o *ObservedCaptchaEvidenceIssuer, _ *CaptchaObservation) {
			o.issuer.state.config.Capabilities.Origin = true
			o.issuer.state.config.Origins = []string{"https://example.com"}
		},
		"action": func(_ *ObservedCaptchaEvidenceIssuer, f *CaptchaObservation) { f.Action.Value = "other" },
	}
	for name, edit := range rows {
		c, i, f := observedCaptchaFixture(t, captchaFlowInput())
		edit(c, &f)
		if c.bindingMatches(i, f) {
			t.Error("a fact with another", name, "matched")
		}
	}
}

// Attribution must carry the configured policy version, no delegation and
// the flow's own actor: an anonymous actor for pre-auth, the subject for an
// authenticated flow and the administrator for an administrator flow.
func TestObservedCaptchaAttributionRequiresTheFlowActor(t *testing.T) {
	command := "AQEBAQEBAQEBAQEBAQEBAQ"
	base := CaptchaAuditAttribution{Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, CorrelationID: identity.CommandID(command), PolicyID: command, PolicyVersion: 3}
	o, intent, _ := observedCaptchaFixture(t, captchaFlowInput())
	if _, ok := o.attribution(intent, base); !ok {
		t.Fatal("the pre-auth attribution was refused")
	}
	foreign := base
	foreign.PolicyVersion = 4
	if _, ok := o.attribution(intent, foreign); ok {
		t.Fatal("a foreign policy version was attributed")
	}
	delegated := base
	delegated.Actor.DelegatedBy = &audit.ActorInput{Kind: audit.ActorHuman, ID: command}
	if _, ok := o.attribution(intent, delegated); ok {
		t.Fatal("a delegated actor was attributed")
	}
	authenticated := captchaFlowInput()
	authenticated.Kind, authenticated.Subject, authenticated.AnonymousFlow, authenticated.PreAuthTransaction, authenticated.Session = FlowAuthenticated, command, "", "", command
	o, intent, _ = observedCaptchaFixture(t, authenticated)
	other := base
	other.Actor = audit.ActorInput{Kind: audit.ActorHuman, ID: "AgICAgICAgICAgICAgICAg"}
	if _, ok := o.attribution(intent, other); ok {
		t.Fatal("another human was attributed to an authenticated flow")
	}
	administrator := authenticated
	administrator.Kind, administrator.Actor = FlowAdministrator, "AgICAgICAgICAgICAgICAg"
	o, intent, _ = observedCaptchaFixture(t, administrator)
	subject := base
	subject.Actor = audit.ActorInput{Kind: audit.ActorHuman, ID: command}
	if _, ok := o.attribution(intent, subject); ok {
		t.Fatal("the subject was attributed as the administrator")
	}
}

// Only the four immutable provider profiles, each with its exact capability
// set and challenge age, have an audited provider.
func TestObservedCaptchaProviderProfiles(t *testing.T) {
	profile := func(provider, apiProfile, api, version, tier string, maxAge time.Duration, capabilities CaptchaCapabilities) CaptchaEvidenceIssuerConfig {
		rc := captchaReplayConfig(t)
		rc.Provider, rc.APIProfile = provider, apiProfile
		replay, err := NewCaptchaReplayPolicy(rc)
		if err != nil {
			t.Fatal(err)
		}
		return CaptchaEvidenceIssuerConfig{Replay: replay, API: api, Version: version, Tier: tier, ChallengeMaxAge: maxAge, Capabilities: capabilities}
	}
	base := CaptchaCapabilities{Hostname: true, ChallengeTime: true}
	withAction := CaptchaCapabilities{Hostname: true, ChallengeTime: true, Action: true}
	scored := CaptchaCapabilities{Hostname: true, ChallengeTime: true, Action: true, Score: true}
	rows := []struct {
		name   string
		config CaptchaEvidenceIssuerConfig
		kind   identity.SecurityProviderKind
	}{
		{"hcaptcha", profile("hcaptcha", "siteverify/publisher_pro", "siteverify", "2026-08-11", "publisher_pro", 2*time.Minute, base), identity.SecurityProviderHCaptcha},
		{"captchafox", profile("captchafox", "siteverify/free", "siteverify", "2026-08-11", "free", 5*time.Minute, base), identity.SecurityProviderCaptchaFox},
		{"recaptcha too old", profile("recaptcha", "classic_siteverify/v3", "classic_siteverify", "v3", "standard", 3*time.Minute, scored), ""},
		{"hcaptcha too old", profile("hcaptcha", "siteverify/publisher_pro", "siteverify", "2026-08-11", "publisher_pro", 3*time.Minute, base), ""},
		{"unknown profile", profile("turnstile", "siteverify/v0", "siteverify", "v1", "free", time.Minute, withAction), ""},
		{"capability mismatch", profile("turnstile", "siteverify/v0", "siteverify", "v0", "free", time.Minute, base), ""},
	}
	for _, row := range rows {
		p, ok := captchaAuditProvider(row.config)
		if ok != (row.kind != "") || p.Kind != row.kind {
			t.Errorf("%s mapped to %v, %v", row.name, p.Kind, ok)
		}
	}
}

// The observed issuer refuses an unbounded audit, an unmapped provider
// profile and a delivery without a sink, and Issue refuses a nil issuer, a
// foreign intent and attribution that cannot build a security event.
func TestObservedCaptchaRefusesIncompleteComposition(t *testing.T) {
	now := testContext().Now
	config := captchaIssuerConfig(t, &now, captchaExecutor{})
	issuer, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	good := CaptchaObservationConfig{Delivery: audit.RecorderConfig{Sink: &captchaAuditSink{}, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second, OnLoss: func(context.Context, *CaptchaAuditError) error { return nil }}
	unbounded := good
	unbounded.AuditTimeout = 0
	sinkless := good
	sinkless.Delivery.Sink = nil
	for name, c := range map[string]CaptchaObservationConfig{"unbounded": unbounded, "sinkless": sinkless} {
		if _, err := NewObservedCaptchaEvidenceIssuer(issuer, c); !errors.Is(err, ErrInvalidPolicy) {
			t.Error(name, "observation accepted", err)
		}
	}
	unmapped := config
	unmapped.Capabilities.Action = false
	unmapped.ExpectedAction = ""
	if other, err := NewCaptchaEvidenceIssuer(unmapped); err == nil {
		if _, err := NewObservedCaptchaEvidenceIssuer(other, good); !errors.Is(err, ErrInvalidPolicy) {
			t.Error("unmapped provider profile accepted", err)
		}
	} else {
		t.Fatal("fixture: the capability-mismatched issuer was refused", err)
	}
	o, intent, _ := observedCaptchaFixture(t, commandFlowInput())
	attribution := CaptchaAuditAttribution{Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", PolicyID: "AQEBAQEBAQEBAQEBAQEBAQ", PolicyVersion: 3}
	if got, err := (*ObservedCaptchaEvidenceIssuer)(nil).Issue(context.Background(), intent, nil, attribution); got != (CaptchaEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Error("nil issuer issued", err)
	}
	if got, err := o.Issue(context.Background(), intent, []byte("synthetic-token"), attribution); err != nil || got.Outcome != EvidenceCommitted {
		t.Fatal("fixture: the well-formed attribution did not issue", got.Outcome, err)
	}
	_, foreignIntent, _ := observedCaptchaFixture(t, commandFlowInput())
	if got, err := o.Issue(context.Background(), foreignIntent, nil, attribution); got != (CaptchaEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Error("intent of another issuer issued", err)
	}
	unbuildable := attribution
	unbuildable.PolicyID = ""
	if got, err := o.Issue(context.Background(), intent, nil, unbuildable); got != (CaptchaEvidenceResult{}) || !errors.Is(err, ErrInvalidEvidenceRequest) {
		t.Error("attribution without a policy issued", err)
	}
}

// lateAuditSink acknowledges a record only once the delivery deadline has
// passed.
type lateAuditSink struct{}

func (lateAuditSink) Append(ctx context.Context, r audit.Record) (audit.AppendResult, error) {
	<-ctx.Done()
	return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
}

func (s lateAuditSink) AppendBatch(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
	var out audit.BatchResult
	for _, r := range records {
		appended, _ := s.Append(ctx, r)
		out.Results = append(out.Results, appended)
	}
	return out, nil
}

// A rejection whose audit record the sink acknowledges only after the audit
// deadline is still an audit loss, reported as committed so reconciliation
// does not write it again.
func TestObservedCaptchaLateAcknowledgementIsACommittedLoss(t *testing.T) {
	now := testContext().Now
	config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
		return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
	}})
	verify := config.Verify
	config.Verify = func(ctx context.Context, r CaptchaVerificationRequest) (CaptchaObservation, error) {
		f, err := verify(ctx, r)
		f.Outcome, f.ExpiresAt = CaptchaRejected, time.Time{}
		return f, err
	}
	issuer, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	var loss *CaptchaAuditError
	o, err := NewObservedCaptchaEvidenceIssuer(issuer, CaptchaObservationConfig{Delivery: audit.RecorderConfig{Sink: lateAuditSink{}, Mode: audit.DeliveryFailClosed}, AuditTimeout: 5 * time.Millisecond, OnLoss: func(_ context.Context, f *CaptchaAuditError) error {
		loss = f
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := NewFlowContext(commandFlowInput())
	if err != nil {
		t.Fatal(err)
	}
	command := "AQEBAQEBAQEBAQEBAQEBAQ"
	intent, err := issuer.Prepare(CaptchaEvidenceRequest{CommandID: command, Flow: flow}, []byte("synthetic-token"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := o.Issue(context.Background(), intent, []byte("synthetic-token"), CaptchaAuditAttribution{Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, CorrelationID: identity.CommandID(command), PolicyID: command, PolicyVersion: 3})
	var failure *CaptchaAuditError
	if !errors.As(err, &failure) || failure != loss || loss.AppendOutcome() != audit.AppendCommitted || result != (CaptchaEvidenceResult{Outcome: EvidenceDenied}) {
		t.Fatal("a late acknowledgement was not a committed audit loss", err)
	}
}

// When the clock turns unusable after verification, the rejection's audit
// event cannot be built: the rejection is reported as an audit loss naming
// only the command, with no record to reconcile.
func TestObservedCaptchaUnbuildableRejectionIsACommandOnlyLoss(t *testing.T) {
	now := testContext().Now
	config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
		return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
	}})
	verified, after := false, 0
	config.Clock = func() time.Time {
		if verified {
			after++
			// Read 1 after verification is the issuer's own, which keeps a
			// usable time; read 2 stamps the audit event and read 3 is the
			// builder's clock, both of which then fail.
			if after > 1 {
				return time.Time{}
			}
		}
		return now
	}
	verify := config.Verify
	config.Verify = func(ctx context.Context, r CaptchaVerificationRequest) (CaptchaObservation, error) {
		f, err := verify(ctx, r)
		f.Outcome, f.ExpiresAt = CaptchaRejected, time.Time{}
		verified = true
		return f, err
	}
	issuer, err := NewCaptchaEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	var loss *CaptchaAuditError
	o, err := NewObservedCaptchaEvidenceIssuer(issuer, CaptchaObservationConfig{Delivery: audit.RecorderConfig{Sink: &captchaAuditSink{}, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second, OnLoss: func(_ context.Context, f *CaptchaAuditError) error {
		loss = f
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := NewFlowContext(commandFlowInput())
	if err != nil {
		t.Fatal(err)
	}
	command := "AQEBAQEBAQEBAQEBAQEBAQ"
	intent, err := issuer.Prepare(CaptchaEvidenceRequest{CommandID: command, Flow: flow}, []byte("synthetic-token"))
	if err != nil {
		t.Fatal(err)
	}
	unbuilt, err := o.Issue(context.Background(), intent, []byte("synthetic-token"), CaptchaAuditAttribution{Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, CorrelationID: identity.CommandID(command), PolicyID: command, PolicyVersion: 3})
	if !errors.Is(err, ErrCaptchaAuditUnavailable) || unbuilt != (CaptchaEvidenceResult{Outcome: EvidenceDenied}) || loss == nil || loss.Record().ID() != "" || loss.CommandID() != identity.CommandID(command) {
		t.Fatal("an unbuildable rejection event was not a command-only audit loss", err)
	}
}

// A rejection whose audit deadline passes after its record is built and
// before it is submitted is a loss naming that record: redaction refuses the
// expired delivery. The bubble's fake time makes the expiry exact. Not
// parallel: it replaces the package's submit step.
func TestObservedCaptchaAuditDeadlineBeforeSubmitIsALoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		original := captchaAuditSubmitStep
		t.Cleanup(func() { captchaAuditSubmitStep = original })
		captchaAuditSubmitStep = func() { time.Sleep(10 * time.Millisecond) }
		now := testContext().Now
		config := captchaIssuerConfig(t, &now, captchaExecutor{resolve: func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
			return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
		}})
		verify := config.Verify
		config.Verify = func(ctx context.Context, r CaptchaVerificationRequest) (CaptchaObservation, error) {
			f, err := verify(ctx, r)
			f.Outcome, f.ExpiresAt = CaptchaRejected, time.Time{}
			return f, err
		}
		issuer, err := NewCaptchaEvidenceIssuer(config)
		if err != nil {
			t.Fatal(err)
		}
		sink := &captchaAuditSink{}
		var loss *CaptchaAuditError
		o, err := NewObservedCaptchaEvidenceIssuer(issuer, CaptchaObservationConfig{Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, AuditTimeout: 5 * time.Millisecond, OnLoss: func(_ context.Context, f *CaptchaAuditError) error {
			loss = f
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		flow, err := NewFlowContext(commandFlowInput())
		if err != nil {
			t.Fatal(err)
		}
		command := "AQEBAQEBAQEBAQEBAQEBAQ"
		intent, err := issuer.Prepare(CaptchaEvidenceRequest{CommandID: command, Flow: flow}, []byte("synthetic-token"))
		if err != nil {
			t.Fatal(err)
		}
		result, err := o.Issue(context.Background(), intent, []byte("synthetic-token"), CaptchaAuditAttribution{Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, CorrelationID: identity.CommandID(command), PolicyID: command, PolicyVersion: 3})
		var failure *CaptchaAuditError
		if !errors.As(err, &failure) || failure != loss || loss.Record().ID() == "" || result != (CaptchaEvidenceResult{Outcome: EvidenceDenied}) || len(sink.records) != 0 {
			t.Fatal("an audit submitted past its deadline was not a loss naming its record", err)
		}
	})
}

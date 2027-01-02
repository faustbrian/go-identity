package risk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

// ErrCaptchaAuditUnavailable reports unconfirmed required rejection audit.
// The verification remains denied; no proof or provider diagnostic is returned.
var ErrCaptchaAuditUnavailable = errors.New("risk: captcha rejection audit unavailable")

// CaptchaAuditAttribution is trusted per-flow audit context, not HTTP input or
// authorization proof. Actor is anonymous for pre-auth, the exact subject for
// authenticated flow, or the exact administrative actor. Delegation is not
// supported by this profile. Command, tenant and subject come only from the
// prepared intent; PolicyVersion must match its immutable policy. Callers must
// not mutate attribution during Issue. IDs use the shared canonical ID profiles.
type CaptchaAuditAttribution struct {
	Actor                      audit.ActorInput
	CorrelationID, CausationID identity.CommandID
	PolicyID                   string
	PolicyVersion              uint64
}

// CaptchaObservationConfig selects required rejection audit using the existing
// recorder. Delivery permits only fail-closed or durable-buffer mode; its
// Redactor must be nil so canonical attribution cannot be removed. AuditTimeout
// is 1ms..5s, including terminal delivery after caller cancellation. Dependencies
// must be bounded and concurrency-safe; the caller owns sinks and shutdown.
// OnLoss is a required bounded operational alert/reconciliation handoff, not a
// domain journal. Its acknowledgement does not prove durable reconciliation.
// Recorder recovery must fit AuditTimeout. OnLoss gets a separate bounded
// cancellation-independent context and must honor it; no goroutine is started.
type CaptchaObservationConfig struct {
	Delivery     audit.RecorderConfig
	AuditTimeout time.Duration
	OnLoss       func(context.Context, *CaptchaAuditError) error
}

// CaptchaAuditError retains one unchanged, already-redacted record for the
// host's existing audit reconciliation protocol. It owns no retry queue or store.
// Retry that record by ID, never Issue again merely to retry audit delivery.
type CaptchaAuditError struct {
	record  audit.Record
	outcome audit.AppendOutcome
	command identity.CommandID
}

func (*CaptchaAuditError) Error() string { return "risk: captcha rejection audit unavailable" }
func (*CaptchaAuditError) Unwrap() error { return ErrCaptchaAuditUnavailable }

// Record returns immutable canonical custody; zero means construction failed.
func (e *CaptchaAuditError) Record() audit.Record { return e.record }

// AppendOutcome distinguishes rejected, committed and unknown delivery.
func (e *CaptchaAuditError) AppendOutcome() audit.AppendOutcome { return e.outcome }

// CommandID retains the original intent even if record construction failed.
func (e *CaptchaAuditError) CommandID() identity.CommandID { return e.command }

// ObservedCaptchaEvidenceIssuer adds rejection auditing to an existing issuer.
// Only verification performed after a proven Missing command can emit here.
// Successful issuance audit and all recovery/replay stay with the native owner.
// Each actual rejected verification is one audit attempt: without a native
// terminal denial receipt a repeated Missing intent can verify and reject again.
// This does not claim exact-once denial, replay detection, lifecycle mutation or
// audit/state atomicity. It starts no goroutines and holds no callback locks.
// Zero is invalid; concurrent use follows the issuer and audit dependency owners.
type ObservedCaptchaEvidenceIssuer struct {
	issuer   CaptchaEvidenceIssuer
	builder  *identity.IdentitySecurityEventV1
	recorder *audit.Recorder
	timeout  time.Duration
	provider identity.SecurityProvider
	onLoss   func(context.Context, *CaptchaAuditError) error
}

type captchaAuditClock struct{ now func() time.Time }

func (c captchaAuditClock) Now() time.Time { return c.now() }

// Format prevents diagnostics from traversing borrowed sink/configuration state.
func (ObservedCaptchaEvidenceIssuer) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.ObservedCaptchaEvidenceIssuer(redacted)")
}

// MarshalJSON refuses implicit export of retained provider/audit composition.
func (ObservedCaptchaEvidenceIssuer) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// MarshalText refuses implicit export of retained provider/audit composition.
func (ObservedCaptchaEvidenceIssuer) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// Format redacts caller-owned sinks and operational callbacks.
func (CaptchaObservationConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaObservationConfig(redacted)")
}

// MarshalJSON refuses implicit export of audit delivery configuration.
func (CaptchaObservationConfig) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText refuses implicit export of audit delivery configuration.
func (CaptchaObservationConfig) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// Format omits correlated actor and policy attribution.
func (CaptchaAuditAttribution) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaAuditAttribution(redacted)")
}

// MarshalJSON refuses implicit export of correlated attribution.
func (CaptchaAuditAttribution) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText refuses implicit export of correlated attribution.
func (CaptchaAuditAttribution) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// Format omits reconciliation identifiers while keeping the stable error text.
func (CaptchaAuditError) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk: captcha rejection audit unavailable")
}

// MarshalJSON refuses implicit export; use Record for explicit audit custody.
func (CaptchaAuditError) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText refuses implicit export; use Record for explicit audit custody.
func (CaptchaAuditError) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// NewObservedCaptchaEvidenceIssuer freezes the selected audit delivery and
// one of the four existing immutable provider profiles. It performs no IO.
// Existing unobserved Issue/Recover APIs retain their historical behavior.
func NewObservedCaptchaEvidenceIssuer(issuer CaptchaEvidenceIssuer, c CaptchaObservationConfig) (*ObservedCaptchaEvidenceIssuer, error) {
	if issuer.state == nil || c.AuditTimeout < time.Millisecond || c.AuditTimeout > 5*time.Second || c.OnLoss == nil || c.Delivery.RecoveryTimeout > c.AuditTimeout || c.Delivery.Redactor != nil || c.Delivery.Mode != audit.DeliveryFailClosed && c.Delivery.Mode != audit.DeliveryDurableBuffer {
		return nil, ErrInvalidPolicy
	}
	p, ok := captchaAuditProvider(issuer.state.config)
	if !ok {
		return nil, ErrInvalidPolicy
	}
	builder, err := identity.NewIdentitySecurityEventV1(captchaAuditClock{issuer.state.config.Clock})
	if err != nil {
		return nil, ErrInvalidPolicy
	}
	delivery := c.Delivery
	// Reuse the risk audit owner's invocation-local primary acknowledgement
	// capture; a rejected fallback cannot prove the primary did not commit.
	delivery.Observer = decisionAuditObserver{next: delivery.Observer}
	delivery.Redactor = audit.RedactorFunc(func(ctx context.Context, r audit.Record) (audit.Record, error) {
		if err := ctx.Err(); err != nil {
			return audit.Record{}, err
		}
		if !r.RedactionApplied() {
			return audit.Record{}, ErrCaptchaAuditUnavailable
		}
		return r, nil
	})
	recorder, err := audit.NewRecorder(delivery)
	if err != nil {
		return nil, ErrInvalidPolicy
	}
	return &ObservedCaptchaEvidenceIssuer{issuer: issuer, builder: builder, recorder: recorder, timeout: c.AuditTimeout, provider: p, onLoss: c.OnLoss}, nil
}

// Issue validates trusted attribution before provider/state access. Rejected
// verification submits one canonical reject or binding-mismatch event. Audit
// failure returns Denied and a redacted CaptchaAuditError for reconciliation;
// it can never turn rejection into proof. Caller cancellation remains visible.
func (o *ObservedCaptchaEvidenceIssuer) Issue(ctx context.Context, i CaptchaEvidenceIntent, token []byte, a CaptchaAuditAttribution) (CaptchaEvidenceResult, error) {
	if o == nil || o.builder == nil || o.recorder == nil || ctx == nil || i.state == nil || i.state.owner != o.issuer.state || i.state.native != nil {
		return CaptchaEvidenceResult{}, ErrInvalidEvidenceRequest
	}
	input, ok := o.attribution(i, a)
	if !ok {
		return CaptchaEvidenceResult{}, ErrInvalidEvidenceRequest
	}
	//glippy:ignore context/no-background -- the preflight build must finish within its own bound even after caller cancellation, as terminal delivery does.
	preflight, cancel := context.WithTimeout(context.WithoutCancel(ctx), o.timeout)
	_, err := o.builder.Build(preflight, input)
	cancel()
	if err != nil {
		return CaptchaEvidenceResult{}, ErrInvalidEvidenceRequest
	}
	return o.issuer.issue(ctx, i, token, func(f CaptchaObservation, cause error) (rejectionErr error) {
		// Terminal delivery deliberately survives caller cancellation, but its
		// successful acknowledgement must not erase the original caller error.
		defer func() { rejectionErr = errors.Join(rejectionErr, ctx.Err()) }()
		//glippy:ignore context/no-background -- terminal delivery deliberately survives caller cancellation under its own bound.
		terminal, cancel := context.WithTimeout(context.WithoutCancel(ctx), o.timeout)
		defer cancel()
		input.OccurredAt = o.issuer.state.config.Clock().UTC()
		input.Action, input.Outcome, input.Reason, input.Provider.Result = o.classify(i, f, cause)
		record, err := o.builder.Build(terminal, input)
		if err != nil {
			return o.auditLoss(ctx, &CaptchaAuditError{command: input.CommandID})
		}
		primary := &decisionPrimaryOutcome{}
		terminal = context.WithValue(terminal, decisionPrimaryOutcomeKey{}, primary)
		captchaAuditSubmitStep()
		delivered, err := o.recorder.Submit(terminal, record)
		if err != nil || terminal.Err() != nil || delivered.Disposition != audit.DeliveryPersisted && delivered.Disposition != audit.DeliveryBuffered {
			outcome := audit.AppendOutcomeOf(err)
			if err == nil && (delivered.Disposition == audit.DeliveryPersisted || delivered.Disposition == audit.DeliveryBuffered) {
				outcome = audit.AppendCommitted
			}
			if err != nil && primary.observed && primary.outcome == audit.AppendUnknown && outcome != audit.AppendCommitted {
				outcome = audit.AppendUnknown
			}
			return o.auditLoss(ctx, &CaptchaAuditError{record: record, outcome: outcome, command: input.CommandID})
		}
		return nil
	})
}

// captchaAuditSubmitStep runs just after a rejection's audit record is built
// and before it is submitted. It does nothing in production; tests replace it
// to let the audit deadline pass inside that window.
var captchaAuditSubmitStep = func() {}

func (o *ObservedCaptchaEvidenceIssuer) auditLoss(ctx context.Context, failure *CaptchaAuditError) error {
	//glippy:ignore context/no-background -- audit-loss reporting must survive caller cancellation under its own bound.
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), o.timeout)
	defer cancel()
	// An operational observer cannot change rejection or leak its diagnostics.
	func() {
		defer func() { _ = recover() }()
		_ = o.onLoss(bounded, failure)
	}()
	return failure
}

func (o *ObservedCaptchaEvidenceIssuer) attribution(i CaptchaEvidenceIntent, a CaptchaAuditAttribution) (identity.SecurityEventInput, bool) {
	f := i.state.request.Flow.state.input
	if a.PolicyVersion != o.issuer.state.config.Replay.state.config.Policy.state.version || a.Actor.DelegatedBy != nil {
		return identity.SecurityEventInput{}, false
	}
	subject, subjectID := identity.SecurityUser, f.Subject
	if f.Subject == "" {
		subject, subjectID = identity.SecurityAuthenticationAttempt, f.ChallengeID
	}
	switch f.Kind {
	case FlowPreAuth:
		if a.Actor.Kind != audit.ActorAnonymous || a.Actor.ID != "" {
			return identity.SecurityEventInput{}, false
		}
		if f.Subject == "" {
			subjectID = f.PreAuthTransaction
		}
	case FlowAuthenticated:
		if a.Actor.Kind != audit.ActorHuman || a.Actor.ID != f.Subject {
			return identity.SecurityEventInput{}, false
		}
	case FlowAdministrator:
		if a.Actor.Kind != audit.ActorHuman || a.Actor.ID != f.Actor {
			return identity.SecurityEventInput{}, false
		}
	default:
		return identity.SecurityEventInput{}, false
	}
	p := o.provider
	p.Result = identity.SecurityProviderResultDenied
	return identity.SecurityEventInput{Action: identity.SecurityCaptchaReject, OccurredAt: o.issuer.state.config.Clock().UTC(), Outcome: audit.OutcomeDenied, Reason: identity.SecurityProviderDenied, TenantID: identity.TenantID(f.Tenant), CommandID: identity.CommandID(i.state.request.CommandID), CorrelationID: a.CorrelationID, CausationID: a.CausationID, Actor: a.Actor, Subject: subject, SubjectID: subjectID, PolicyID: a.PolicyID, PolicyVersion: a.PolicyVersion, Provider: p}, true
}

func (o *ObservedCaptchaEvidenceIssuer) classify(i CaptchaEvidenceIntent, f CaptchaObservation, cause error) (identity.SecurityAction, audit.Outcome, identity.SecurityReason, identity.SecurityProviderResult) {
	action, outcome, reason, result := identity.SecurityCaptchaReject, audit.OutcomeDenied, identity.SecurityProviderDenied, identity.SecurityProviderResultDenied
	switch {
	case errors.Is(cause, context.Canceled):
		return action, audit.OutcomeFailed, identity.SecurityCancelled, identity.SecurityProviderResultUnavailable
	case errors.Is(cause, context.DeadlineExceeded):
		return action, audit.OutcomeFailed, identity.SecurityTimeout, identity.SecurityProviderResultTimeout
	}
	switch f.Outcome {
	case CaptchaRejected:
		return action, outcome, reason, result
	case CaptchaBindingMismatch:
		return identity.SecurityCaptchaBindingMismatch, outcome, reason, identity.SecurityProviderBindingMismatch
	case CaptchaUnavailable, CaptchaUnsupported:
		return action, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderResultUnavailable
	case CaptchaMalformed:
		return action, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderMalformed
	case CaptchaThrottled:
		return action, outcome, identity.SecurityRateLimited, identity.SecurityProviderThrottled
	case CaptchaCancelled:
		return action, audit.OutcomeFailed, identity.SecurityCancelled, identity.SecurityProviderResultUnavailable
	case CaptchaAmbiguous:
		return action, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderAmbiguous
	case CaptchaSolved:
		// A solved provider fact may still fail the issuer's binding or policy.
	default:
		return action, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderMalformed
	}
	if cause != nil {
		return action, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderResultUnavailable
	}
	if f.Outcome == CaptchaSolved && !o.bindingMatches(i, f) {
		return identity.SecurityCaptchaBindingMismatch, outcome, reason, identity.SecurityProviderBindingMismatch
	}
	if f.Outcome == CaptchaSolved {
		c := o.issuer.state.config
		now := c.Clock().UTC()
		expiredEvidence := !f.ExpiresAt.IsZero() && !now.Before(f.ExpiresAt)
		expiredChallenge := c.Capabilities.ChallengeTime && !f.ChallengeTime.IsZero() && !now.Before(f.ChallengeTime.Add(c.ChallengeMaxAge))
		if expiredEvidence || expiredChallenge {
			return action, outcome, identity.SecurityExpired, identity.SecurityProviderAccepted
		}
		if c.ScoreThreshold != nil && f.ScoreAvailable && f.Score >= 0 && f.Score <= 1 && f.Score < *c.ScoreThreshold {
			return action, outcome, identity.SecurityRiskDenied, identity.SecurityProviderAccepted
		}
		return action, audit.OutcomeFailed, identity.SecurityProviderUnavailable, identity.SecurityProviderMalformed
	}
	return action, outcome, reason, result
}

func (o *ObservedCaptchaEvidenceIssuer) bindingMatches(i CaptchaEvidenceIntent, f CaptchaObservation) bool {
	c := o.issuer.state.config
	b := i.state.replay.state.binding
	if f.Flow.state == nil || f.Flow.state.input != b.Flow || f.CommandID != i.state.request.CommandID {
		return false
	}
	if f.Provider != b.Provider || f.Site != b.Site || f.APIProfile != b.APIProfile || f.ConfigurationVersion != b.ConfigurationVersion || f.API != c.API || f.Version != c.Version || f.Tier != c.Tier {
		return false
	}
	if c.Capabilities.Hostname && (!f.Hostname.Available || !slices.Contains(c.Hostnames, f.Hostname.Value)) {
		return false
	}
	if c.Capabilities.Origin && (!f.Origin.Available || !slices.Contains(c.Origins, f.Origin.Value)) {
		return false
	}
	return !c.Capabilities.Action || f.Action.Available && f.Action.Value == c.ExpectedAction
}

func captchaAuditProvider(c CaptchaEvidenceIssuerConfig) (identity.SecurityProvider, bool) {
	p := identity.SecurityProvider{Version: 1}
	r := c.Replay.state.config
	want := CaptchaCapabilities{Hostname: true, ChallengeTime: true}
	switch {
	case r.Provider == "turnstile" && c.API == "siteverify" && c.Version == "v0" && c.Tier == "free" && r.APIProfile == "siteverify/v0":
		p.Kind, p.Profile = identity.SecurityProviderTurnstile, identity.SecurityCaptchaTurnstileFree
		want.Action = true
	case r.Provider == "recaptcha" && c.API == "classic_siteverify" && c.Version == "v3" && c.Tier == "standard" && r.APIProfile == "classic_siteverify/v3":
		p.Kind, p.Profile = identity.SecurityProviderRecaptcha, identity.SecurityCaptchaRecaptchaStandard
		want.Action, want.Score = true, true
		if c.ChallengeMaxAge > 2*time.Minute {
			return identity.SecurityProvider{}, false
		}
	case r.Provider == "hcaptcha" && c.API == "siteverify" && c.Version == "2026-08-11" && c.Tier == "publisher_pro" && r.APIProfile == "siteverify/publisher_pro":
		p.Kind, p.Profile = identity.SecurityProviderHCaptcha, identity.SecurityCaptchaHCaptchaPublisherPro
		if c.ChallengeMaxAge > 2*time.Minute {
			return identity.SecurityProvider{}, false
		}
	case r.Provider == "captchafox" && c.API == "siteverify" && c.Version == "2026-08-11" && c.Tier == "free" && r.APIProfile == "siteverify/free":
		p.Kind, p.Profile = identity.SecurityProviderCaptchaFox, identity.SecurityCaptchaCaptchaFoxFree
	default:
		return identity.SecurityProvider{}, false
	}
	if c.Capabilities != want {
		return identity.SecurityProvider{}, false
	}
	return p, true
}

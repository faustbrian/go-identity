package passwordpostgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// phoneResetSuppressedInput is the sealed original of a suppressed request.
// It holds no phone number, recipient, credential or factor: only the
// authenticated flow (its identifier binding is a keyed digest), the signed
// risk use and the request intent digest. Every retry supplies the number
// again, and the intent digest proves it is the original one.
type phoneResetSuppressedInput struct {
	Schema       uint8
	Consumer     identity.CommandID
	Risk         phoneResetStoredRisk
	Flow         phoneResetStoredFlow
	ObservedAt   time.Time
	RequestInput []identity.FeatureField
}

const phoneResetSuppressedInputSchema = 2

// PreparePhonePasswordResetRequestKeyOutcome is the kernel's suppression
// callback. An eligible account seals the same input as without suppression
// and reports its subject. An absent, unverified or ineligible account seals
// a number-free suppressed input that consumes the request's own subjectless
// initiation evidence, and reports a suppressed request.
func (p *phoneResetKeyPhase) PreparePhonePasswordResetRequestKeyOutcome(ctx context.Context, k kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, kernel.PhonePasswordResetRequestPreparationOutcome, error) {
	var none kernel.PhonePasswordResetRequestPreparationOutcome
	if ctx == nil || p == nil || p.service == nil || p.service.source == nil || p.service.primary == nil || !p.service.c.Suppression {
		return nil, none, password.ErrPasswordWork
	}
	if k.Scope.TenantID != p.request.TenantID || k.Scope.ActorKind != authorization.SubjectServiceAccount ||
		k.Scope.ActorKind != p.request.Caller.Request.Subject.Kind || k.Scope.ActorID != identity.ActorID(p.request.Caller.Request.Subject.ID) {
		return nil, none, password.ErrPasswordWork
	}
	if _, err := identity.ParseCommandID(string(k.Admission.CommandID)); err != nil {
		return nil, none, password.ErrPasswordWork
	}
	// Refuse a foreign mapping binding before any source selection.
	if _, err := p.service.inputAAD(k); err != nil {
		return nil, none, err
	}
	selected, err := p.service.source.prepare(ctx, p.request)
	if err != nil {
		return nil, none, err
	}
	if !selected.suppressed {
		wire, subject, err := p.sealSelected(ctx, k, intent, selected)
		if err != nil {
			return nil, none, err
		}
		if err := identity.CallerCause(ctx); err != nil {
			clear(wire)
			return nil, none, err
		}
		if subject == "" {
			clear(wire)
			return nil, none, password.ErrPasswordWork
		}
		return wire, kernel.PhonePasswordResetRequestPreparationOutcome{Subject: subject}, nil
	}
	wire, err := p.sealSuppressed(ctx, k, intent, selected)
	if err != nil {
		return nil, none, err
	}
	if err := identity.CallerCause(ctx); err != nil {
		clear(wire)
		return nil, none, err
	}
	return wire, kernel.PhonePasswordResetRequestPreparationOutcome{Suppressed: true}, nil
}

func (p *phoneResetKeyPhase) sealSuppressed(ctx context.Context, k kernel.RequestKeyPreparationBinding, intent identity.RequestIntent, selected phonePasswordRecoverySelection) ([]byte, error) {
	s := p.service
	aad, err := s.inputAAD(k)
	if err != nil {
		return nil, err
	}
	f, err := selected.flow.Bindings()
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	admission, err := newPhonePasswordRecoverySuppressedRisk(s.primary.pool, s.c.Risk, p.request.Caller, f.Binding.ID)
	if err != nil {
		return nil, err
	}
	original := phoneResetOriginalRisk(p.request, selected)
	// The evidence must have been issued for this request's own flow: the
	// original names it, and evidence for another flow does not resolve.
	use, err := admission.issuer.PrepareUse(ctx, original, risk.EvidenceUseRequest{CommandID: string(k.Admission.CommandID), Actor: original.Actor, Recovery: original.Recovery, Reference: p.request.RiskEvidence})
	if err != nil {
		return nil, err
	}
	spec := s.suppressedSpec(p.request, k.Admission.CommandID, f.Binding)
	command, plan, err := admission.repository.PrepareEvidenceUse(spec, original, use)
	if err != nil {
		return nil, err
	}
	prepared, _ := command.Feature()
	if want, err := s.suppressedUseSpec(p.request, k.Admission.CommandID, f.Binding, plan); err != nil || !sameFeatureSpec(prepared, want) {
		return nil, password.ErrPasswordWork
	}
	flow, err := storePhoneResetFlow(selected.flow)
	if err != nil {
		return nil, err
	}
	st := phoneResetSuppressedInput{Schema: phoneResetSuppressedInputSchema, Consumer: k.Admission.CommandID, Risk: phoneResetStoredRisk(plan), Flow: flow, ObservedAt: selected.observedAt}
	st.RequestInput, _ = intent.Fields()
	plain, err := json.Marshal(st)
	defer clear(plain)
	if err != nil || len(plain) > maximumKeyedPasswordCustody-4096 {
		return nil, password.ErrPasswordWork
	}
	sealed, err := s.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: s.c.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, readerFailure(ctx)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > maximumKeyedPasswordCustody {
		clear(wire)
		return nil, password.ErrPasswordWork
	}
	return wire, nil
}

// suppressedSpec is the suppressed request's command before its risk fields:
// bound to the request's own flow, never to a user.
func (s *phoneResetRequestService) suppressedSpec(r phone.PasswordResetRequestRequestSpec, consumer identity.CommandID, flow session.PreAuthBinding) identity.FeatureCommandSpec {
	op := kernel.PhonePasswordResetSuppressedRequestOperation()
	return identity.FeatureCommandSpec{Operation: op, Binding: identity.CommandBinding{CommandID: consumer, TenantID: r.TenantID, AnonymousFlowID: string(flow.ID), ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: r.Caller.Request.Subject.Kind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.primary.c.PolicyID, PolicyVersion: flow.Intent.PolicyVersion, CorrelationID: string(consumer)}}
}

// suppressedUseSpec rebuilds the exact risk use command from the live request
// and the sealed plan, so the number never has to be stored. The risk owner
// authenticates the result against the signed plan.
func (s *phoneResetRequestService) suppressedUseSpec(r phone.PasswordResetRequestRequestSpec, consumer identity.CommandID, flow session.PreAuthBinding, plan kernel.RiskEvidencePlan) (identity.FeatureCommandSpec, error) {
	number, err := r.Number.Record()
	if err != nil {
		return identity.FeatureCommandSpec{}, password.ErrPasswordWork
	}
	spec := s.suppressedSpec(r, consumer, flow)
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	spec.Fields = []identity.FeatureField{
		{Name: "risk.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: append([]byte(nil), plan.IntentDigest[:]...)}},
		text("risk.use.number", number.E164),
		text("risk.use.preauth", string(flow.ID)),
		text("risk.use.attempt", string(r.CommandID)),
		text("risk.use.network", r.Network),
		text("risk.use.device", r.Device),
		text("risk.use.identifier", hex.EncodeToString(flow.Intent.IdentifierBinding[:])),
	}
	// A feature command keeps its fields in name order.
	slices.SortFunc(spec.Fields, func(a, b identity.FeatureField) int { return strings.Compare(a.Name, b.Name) })
	return spec, nil
}

func sameFeatureSpec(a, b identity.FeatureCommandSpec) bool {
	x, e1 := json.Marshal(a)
	y, e2 := json.Marshal(b)
	return e1 == nil && e2 == nil && string(x) == string(y)
}

// openSuppressedInput authenticates a suppressed original under the same
// mapping binding as any input. ok is false for a non-suppressed input.
func (s *phoneResetRequestService) openSuppressedInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte, intent identity.RequestIntent) (phoneResetSuppressedInput, bool, error) {
	var st phoneResetSuppressedInput
	plain, err := s.decryptInput(ctx, k, wire)
	defer clear(plain)
	if err != nil {
		return st, false, err
	}
	var probe struct{ Schema uint8 }
	if json.Unmarshal(plain, &probe) != nil {
		return st, false, password.ErrPasswordWork
	}
	if probe.Schema != phoneResetSuppressedInputSchema {
		return st, false, nil
	}
	actual, projected := intent.Fields()
	if decodeKeyedPasswordJSON(plain, &st) != nil || st.Consumer != k.Admission.CommandID || st.Flow.TenantID != k.Scope.TenantID || st.Flow.Policy != s.primary.c.PolicyID || st.Flow.PolicyVersion != k.PolicyVersion || st.Flow.Action != "identity.phone.password-reset-request" || st.ObservedAt.IsZero() || !projected || !sameFeatureFields(actual, st.RequestInput) {
		return phoneResetSuppressedInput{}, false, password.ErrPasswordWork
	}
	return st, true, nil
}

func sameFeatureFields(a, b []identity.FeatureField) bool {
	x, e1 := json.Marshal(a)
	y, e2 := json.Marshal(b)
	return e1 == nil && e2 == nil && string(x) == string(y)
}

func (st phoneResetSuppressedInput) flow() (session.PreAuthTransaction, error) {
	f := st.Flow
	return session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: session.PreAuthBinding{ID: f.ID, Intent: session.PreAuthIntent{TenantID: f.TenantID, Action: f.Action, Origin: f.Origin, CallbackURL: f.Callback, Nonce: f.Nonce, IdentifierBinding: f.Identifier, PolicyID: f.Policy, PolicyVersion: f.PolicyVersion, Purpose: session.PreAuthPhonePasswordRecovery}, IssuedAt: f.IssuedAt, ExpiresAt: f.ExpiresAt}, Cookie: f.Cookie, Version: f.Version})
}

// requestSuppressed runs or replays the suppressed request. Its result is
// computed exactly as an eligible request's: accepted on commit, and a
// journaled send-limited refusal with the number's current wait.
func (s *phoneResetRequestService) requestSuppressed(ctx context.Context, r phone.PasswordResetRequestRequestSpec, st phoneResetSuppressedInput) (phone.PasswordResetRequestResult, error) {
	original, err := st.flow()
	if err != nil {
		return phone.PasswordResetRequestResult{}, password.ErrPasswordWork
	}
	f, err := original.Bindings()
	if err != nil {
		return phone.PasswordResetRequestResult{}, password.ErrPasswordWork
	}
	admission, err := newPhonePasswordRecoverySuppressedRisk(s.primary.pool, s.c.Risk, r.Caller, f.Binding.ID)
	if err != nil {
		return phone.PasswordResetRequestResult{}, err
	}
	plan := kernel.RiskEvidencePlan(st.Risk)
	spec, err := s.suppressedUseSpec(r, st.Consumer, f.Binding, plan)
	if err != nil {
		return phone.PasswordResetRequestResult{}, err
	}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil || admission.repository.ValidateRiskEvidenceCommand(command, plan) != nil {
		return phone.PasswordResetRequestResult{}, password.ErrPasswordWork
	}
	number, _ := r.Number.Record()
	phase := &phoneResetSuppressedPhase{config: s.primary.c, sms: s.c.SMS, flow: original, number: number.E164, command: command, riskPlan: plan, observedAt: st.ObservedAt}
	coordinator, registry, err := s.suppressedCoordinator(phase, admission)
	if err != nil {
		return phone.PasswordResetRequestResult{}, err
	}
	phase.coordinator, phase.registry = coordinator, registry
	b := spec.Binding
	q := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, AnonymousFlowID: b.AnonymousFlowID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID}
	caller := r.Caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(b.AnonymousFlowID)}
	observed, err := coordinator.ObserveCommandAdmission(ctx, q, caller)
	if err != nil {
		return s.phoneResetReceipt(ctx, r, b.CommandID, identity.CommandResult{}, err)
	}
	if !observed.Absent && observed.Record.Outcome != identity.CommitOutcomeInProgress {
		result, err := coordinator.RecoverFeatureCommand(ctx, q, caller)
		return s.phoneResetReceipt(ctx, r, b.CommandID, result, err)
	}
	result, err := phase.execute(ctx)
	return s.phoneResetReceipt(ctx, r, b.CommandID, result, err)
}

// phoneResetReceipt maps a request outcome for an eligible and a suppressed
// request alike. A journaled send-limited refusal reads the number's current
// wait on the call and on every same-key replay.
func (s *phoneResetRequestService) phoneResetReceipt(ctx context.Context, r phone.PasswordResetRequestRequestSpec, id identity.CommandID, result identity.CommandResult, err error) (phone.PasswordResetRequestResult, error) {
	out := phone.PasswordResetRequestResult{CommandID: id, Outcome: result.Outcome, RetryAfter: result.RetryAfter}
	var typed kernel.TypedFeatureFailureError
	if errors.As(err, &typed) && typed.Code == kernel.FeatureFailureOTPSendLimited {
		number, nerr := r.Number.Record()
		if nerr != nil {
			return out, password.ErrPasswordWork
		}
		retry, rerr := s.c.SMS.SendRetryAfter(ctx, s.primary.pool.Raw(), r.TenantID, number.E164)
		if rerr != nil {
			return out, rerr
		}
		refusal := otp.NewSendLimitedError(retry)
		out.Outcome, out.RetryAfter = identity.CommitOutcomeNotCommitted, refusal.RetryAfter
		return out, refusal
	}
	return out, err
}

func (s *phoneResetRequestService) suppressedCoordinator(phase *phoneResetSuppressedPhase, admission *phonePasswordRecoveryRisk) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.source.directory, audits, outbox, phase, admission.repository})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.primary.pool, registry, s.primary.c.Coordinator)
	if err != nil {
		return nil, nil, err
	}
	return coordinator, registry, nil
}

// phoneResetSuppressedPhase is the record-free suppressed request. In the
// sole Work it locks the request's own flow, consumes its subjectless
// initiation evidence through the risk participant, and charges the number's
// send family. It issues, stores and delivers nothing.
type phoneResetSuppressedPhase struct {
	config      SigninConfig
	sms         *otppg.PhonePasswordResetIssuer
	flow        session.PreAuthTransaction
	number      string
	command     identity.Command
	riskPlan    kernel.RiskEvidencePlan
	observedAt  time.Time
	coordinator *kernel.Coordinator
	registry    *kernel.ContributorRegistry
}

func (*phoneResetSuppressedPhase) Descriptor() kernel.ContributorDescriptor {
	return phoneVerificationDescriptor()
}
func (*phoneResetSuppressedPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.PhonePasswordResetSuppressedRequestOperation()}
}

func (p *phoneResetSuppressedPhase) plan() (kernel.CommandPlan, error) {
	b := sourceBinding(p.command)
	op := kernel.PhonePasswordResetSuppressedRequestOperation()
	plan, err := resetServiceAuditDeclaration(b, op, p.registry.Descriptors(), "otp_request", 0, 0, p.observedAt)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	plan.Feature.Contributor = p.Descriptor()
	plan.Lifecycle = &kernel.LifecyclePlan{EventType: kernel.PhonePasswordResetSuppressedRequestEvent}
	plan.RiskEvidence = &p.riskPlan
	return p.coordinator.PrepareCommandPlan(b, p.command, plan)
}

func (p *phoneResetSuppressedPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || c != p.command || plan.Feature == nil || plan.Feature.Contributor != p.Descriptor() || plan.Feature.Operation != kernel.PhonePasswordResetSuppressedRequestOperation() || plan.SubjectType != "otp_request" || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: kernel.PhonePasswordResetSuppressedRequestEvent}) || plan.RiskEvidence == nil || *plan.RiskEvidence != p.riskPlan || plan.Capability != nil || plan.CapabilityIssuance != nil || plan.Delivery != nil || plan.OTP != nil || plan.CommandCounters != nil || plan.CaptchaEvidence != nil || len(plan.Audits) != 1 || !plan.Audits[0].Required {
		return password.ErrPasswordWork
	}
	return nil
}

func (p *phoneResetSuppressedPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if c != p.command {
		return identity.FeatureReceipt{}, password.ErrPasswordWork
	}
	if err := sessionpg.RequirePreAuth(ctx, w, p.config.Session, p.flow); err != nil {
		return identity.FeatureReceipt{}, err
	}
	recheck := func() error {
		now, err := w.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		if !now.Before(p.riskPlan.ExpiresAt) {
			return identity.ForbiddenError{}
		}
		return nil
	}
	if err := p.sms.ChargeSuppressed(ctx, w, p, c, p.flow, p.number, recheck); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.PhonePasswordResetSuppressedRequestOperation()}, nil
}

func (p *phoneResetSuppressedPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, f, _, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != sourceBinding(c) || f.Contributor != p.Descriptor() || f.Operation != kernel.PhonePasswordResetSuppressedRequestOperation() {
		return password.ErrPasswordWork
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.riskPlan.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

// RecoverParticipant votes from the decoy challenge ChargeSuppressed writes
// under this command: a retained decoy blocks a negative vote. The
// coordinator still requires every other owner, including the risk
// participant, to prove absence before terminalizing a rollback.
func (p *phoneResetSuppressedPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, _, err := w.FeatureScope(p)
	if err != nil || b != sourceBinding(p.command) || f.Contributor != p.Descriptor() || f.Operation != kernel.PhonePasswordResetSuppressedRequestOperation() {
		return kernel.RecoveryUnknown, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if p.sms == nil {
		return kernel.RecoveryUnknown, password.ErrPasswordWork
	}
	return p.sms.RecoverSuppressedChallenge(ctx, w, b)
}

func (p *phoneResetSuppressedPhase) execute(ctx context.Context) (identity.CommandResult, error) {
	plan, err := p.plan()
	if err != nil {
		return identity.CommandResult{}, err
	}
	b := sourceBinding(p.command)
	reservation, receipt, err := p.coordinator.ReserveCommand(ctx, b, p.command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return receipt, err
	}
	w, err := p.coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	//glippy:ignore discarded-error -- safety net for early returns; after Commit it only reports closed Work.
	defer p.coordinator.Abort(w, identity.UnavailableError{})
	receipt, err = p.coordinator.ApplyFeature(ctx, w, p.command)
	if err != nil {
		return p.coordinator.Abort(w, err)
	}
	return p.coordinator.Commit(w, receipt)
}

// CheckSuppressionStorage reports whether the installed request-key and risk
// storage support suppression. With Suppression set, call it at startup so a
// binary deployed before either migration refuses to start.
func (s *PhonePasswordResetRequestService) CheckSuppressionStorage(ctx context.Context) error {
	if ctx == nil || s == nil || s.read == nil {
		return password.ErrPasswordWork
	}
	native := s.read()
	if !native.c.Suppression {
		return password.ErrPasswordWork
	}
	coordinator, err := native.coordinator(&phoneResetKeyPhase{service: native}, nil)
	if err != nil {
		return err
	}
	if err := coordinator.CheckPhonePasswordResetRequestSuppressionStorage(ctx); err != nil {
		return err
	}
	return riskpg.CheckIssuedEvidenceSuppressionStorage(ctx, native.primary.pool, native.c.Risk.Store.Schema, native.primary.c.Repository.MaximumDuration)
}

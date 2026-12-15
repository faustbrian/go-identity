package postgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// Invocation-local immutable original inputs; only the real recipient selected
// after this Work's creation is retained for its final bounded current check.
// No Work, code or bearer survives the synchronous public call.
type phoneSignupVerifyExecution struct {
	service     *phoneSignupVerifyService
	coordinator *kernel.Coordinator
	registry    *kernel.ContributorRegistry
	command     identity.Command
	intent      kernel.PhoneSignupCreationIntent
	original    otp.ChallengeSpec
	authority   AttemptAuthority
	record      session.Session
	attempt     kernel.OTPAttemptPlan
	recipient   kernel.RecipientRecord
}

var _ kernel.PhoneSignupCreationContributor = (*phoneSignupVerifyExecution)(nil)
var _ session.IssueExecutor = (*phoneSignupVerifyExecution)(nil)

func (*phoneSignupVerifyExecution) Descriptor() kernel.ContributorDescriptor {
	return kernel.PhoneSignupVerifyRegistration().Contributor
}
func (*phoneSignupVerifyExecution) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.PhoneSignupVerifyRegistration().Operation}
}

func (e *phoneSignupVerifyExecution) PhoneSignupCreation(c identity.Command) (kernel.PhoneSignupCreationIntent, *kernel.PhoneEnrollmentDomain, error) {
	if e == nil || e.service == nil || c != e.command || e.command == (identity.Command{}) {
		return kernel.PhoneSignupCreationIntent{}, nil, ErrInvalidCommand
	}
	return e.intent, e.service.domain, nil
}

func (e *phoneSignupVerifyExecution) ValidateFeatureCommand(c identity.Command, p kernel.CommandPlan) error {
	if e == nil || e.service == nil || c != e.command || c == (identity.Command{}) || p.Feature == nil || *p.Feature != kernel.PhoneSignupVerifyRegistration() ||
		p.SubjectType != "authentication_attempt" || p.OTP == nil || *p.OTP != e.attempt || p.OTP.Mode != kernel.OTPConsume ||
		p.Lifecycle == nil || *p.Lifecycle != (kernel.LifecyclePlan{EventType: "identifier.verified.v1", AfterVersion: 1}) ||
		p.Capability != nil || p.CapabilityIssuance != nil || p.Delivery != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation ||
		p.SignupAcceptance || p.MFACompletion != nil || p.MFAContinuation != nil || len(p.Audits) != 1 || p.Audits[0].EventType != "identity.identifier.verify" || !p.Audits[0].Required || p.Audits[0].RetentionClass != "protected" {
		return ErrInvalidCommand
	}
	f, ok := c.Feature()
	if !ok || f.Operation != kernel.PhoneSignupVerifyRegistration().Operation || f.Binding.UserID != "" || f.Binding.RecordID != string(f.Binding.CommandID) {
		return ErrInvalidCommand
	}
	actual, err := sessionpg.PhoneSignupSession(c)
	if err != nil {
		return ErrInvalidCommand
	}
	wantedFields, err := sessionpg.PhoneSignupSessionFields(e.record)
	if err != nil {
		return ErrInvalidCommand
	}
	actualFields, err := sessionpg.PhoneSignupSessionFields(actual)
	if err != nil || !reflect.DeepEqual(wantedFields, actualFields) {
		return ErrInvalidCommand
	}
	custody, err := e.service.store.codec.restoreCustody(f)
	if err != nil || custody.authority == nil || *custody.authority != e.authority {
		return ErrInvalidCommand
	}
	bound, _ := custody.record.Attempt.Continuation.Bindings()
	if !bytes.Equal(appendSendContinuation(nil, custody.record.Attempt.Continuation), appendSendContinuation(nil, e.original.Continuation)) || string(e.intent.EnrollmentCommandID) != bound.Scope.ChallengeID || bound.Scope.ChallengeID == string(f.Binding.CommandID) {
		return ErrInvalidCommand
	}
	fields, err := kernel.PhoneSignupCreationFields(e.intent)
	if err != nil {
		return err
	}
	fields = append(fields, wantedFields...)
	count := 0
	for _, actual := range f.Fields {
		if actual.Name == "otp.attempt-custody" || actual.Name == "otp.digest-key-version" {
			continue
		}
		matched := false
		for _, wanted := range fields {
			if actual.Name == wanted.Name && reflect.DeepEqual(actual.Value, wanted.Value) {
				matched = true
				break
			}
		}
		if !matched {
			return ErrInvalidCommand
		}
		count++
	}
	if count != len(fields) {
		return ErrInvalidCommand
	}
	return e.service.store.ValidateOTPAttemptCommand(c, e.attempt)
}

func (e *phoneSignupVerifyExecution) checkOriginal(ctx context.Context, w kernel.Work, c identity.Command) error {
	if e == nil || e.service == nil || c != e.command {
		return ErrInvalidCommand
	}
	b, feature, _, err := w.FeatureScope(e)
	f, ok := c.Feature()
	if err != nil || !ok || b != f.Binding || feature != kernel.PhoneSignupVerifyRegistration() {
		return ErrInvalidCommand
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, e, e.authority.Directory); err != nil {
		return err
	}
	bound, _ := e.original.Continuation.Bindings()
	original, selected := phoneSignupContinuation(e.original.Continuation)
	cookie, present := c.PreAuthCookie()
	if !selected || !present {
		return ErrInvalidCommand
	}
	if _, err := authenticateOriginalPreAuth(ctx, e.service.store.preauth, original, cookie); err != nil {
		return err
	}
	flow, _ := original.Bindings()
	if b.AnonymousFlowID != string(flow.Binding.ID) || b.TenantID != flow.Binding.Intent.TenantID || b.PolicyID != flow.Binding.Intent.PolicyID || b.PolicyVersion != flow.Binding.Intent.PolicyVersion || bound.RememberPolicy != flow.Binding.Intent.Remember {
		return ErrInvalidCommand
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if original.Check(now, flow.Binding, flow.Cookie) != nil || now.Before(e.original.IssuedAt) || !now.Before(e.original.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (e *phoneSignupVerifyExecution) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	// The coordinator calls input admission on both sides of ReserveOTP.
	// Its exact OTP owner checks issued flow before comparison, then owns the
	// reserved/finalized successor. An issued-only check here rejects that same
	// command's legitimate reservation instead of adding possession authority.
	return e.checkOriginal(ctx, w, c)
}

func (e *phoneSignupVerifyExecution) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, e, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := w.OTPConsumption(e); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := e.checkOriginal(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := e.service.domain.ApplySignupCreation(ctx, w, e, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	f, _ := c.Feature()
	scope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(f.Binding.TenantID), SubjectID: authorization.SubjectID(e.intent.Identifier.UserID), PolicyNamespace: e.service.store.namespace}
	if _, err := authoritypg.InitializeAuthority(ctx, w, scope, e.service.config.Session.MaximumDuration); err != nil {
		return identity.FeatureReceipt{}, custodyFailure(ctx)
	}
	recipient, err := e.service.domain.SignupCreationRecipient(ctx, w, e, c)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	e.recipient = recipient
	return e.service.effect.Apply(ctx, w, e, c, e.service.domain)
}

func (e *phoneSignupVerifyExecution) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := e.checkOriginal(ctx, w, c); err != nil {
		return err
	}
	if err := w.RequireRecipient(ctx, e, e.recipient); err != nil {
		return err
	}
	if err := sessionpg.RequireSession(ctx, w, e.service.config.Session, e.record); err != nil {
		return err
	}
	scope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(e.intent.Creation.Binding.TenantID), SubjectID: authorization.SubjectID(e.intent.Identifier.UserID), PolicyNamespace: e.service.store.namespace}
	if err := authoritypg.RequireAuthority(ctx, w, scope, 1, e.service.config.Session.MaximumDuration); err != nil {
		return custodyFailure(ctx)
	}
	return e.checkOriginal(ctx, w, c)
}

func (e *phoneSignupVerifyExecution) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if e == nil || e.service == nil {
		return kernel.RecoveryUnknown, ErrInvalidCommand
	}
	return e.service.effect.Recover(ctx, w, e)
}

func (e *phoneSignupVerifyExecution) plan() (kernel.CommandPlan, error) {
	f, ok := e.command.Feature()
	if !ok {
		return kernel.CommandPlan{}, ErrInvalidCommand
	}
	b := f.Binding
	when := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return when }, IDGenerator: func() (string, error) { return "phone-signup-binding", nil }})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: when, Action: "identity.identifier.verify", Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "authentication_attempt", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{NoChange: true}, Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "aggregate.type": "authentication_attempt", "aggregate.id": b.RecordID,
			"aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, f.Operation, "authentication_attempt", record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	registration := kernel.PhoneSignupVerifyRegistration()
	return kernel.CommandPlan{Contributors: e.registry.Descriptors(), Feature: &registration, SubjectType: "authentication_attempt", OTP: &e.attempt,
		Lifecycle: &kernel.LifecyclePlan{EventType: "identifier.verified.v1", AfterVersion: 1}, Audits: []kernel.AuditPlan{{EventType: "identity.identifier.verify", SchemaVersion: 1, BindingDigest: digest, Required: true,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected"}}}, nil
}

func (e *phoneSignupVerifyExecution) ExecuteIssue(ctx context.Context, request session.IssueRequest) (session.IssueExecution, error) {
	command, record, ok := request.PhoneSignupCommand()
	if e == nil || !ok || command != e.command || record != e.record {
		return session.IssueExecution{}, ErrInvalidCommand
	}
	f, _ := command.Feature()
	raw, err := e.plan()
	if err != nil {
		return session.IssueExecution{}, err
	}
	plan, err := e.coordinator.PrepareOTPReservationPlan(f.Binding, command, raw)
	if err != nil {
		return session.IssueExecution{}, err
	}
	denial, err := e.coordinator.RecordOTPAttemptDenial(ctx, f.Binding, command, plan)
	var conflict identity.ConflictError
	if denial.Outcome != identity.CommitOutcomeConflict || !errors.As(err, &conflict) {
		return session.IssueExecution{Receipt: denial}, err
	}
	reserved, receipt, err := e.coordinator.ReserveOTPCommand(ctx, f.Binding, command, plan)
	if err != nil || reserved == (kernel.Reservation{}) {
		return session.IssueExecution{Receipt: receipt, Replayed: true}, err
	}
	w, err := e.coordinator.Begin(ctx, reserved)
	if err != nil {
		return session.IssueExecution{}, err
	}
	defer e.coordinator.Abort(w, identity.UnavailableError{})
	receipt, err = e.coordinator.ApplyFeature(ctx, w, command)
	if err == nil {
		receipt, err = e.coordinator.Commit(w, receipt)
	} else {
		receipt, err = e.coordinator.Abort(w, err)
	}
	out := session.IssueExecution{Receipt: receipt}
	if receipt.Outcome == identity.CommitOutcomeCommitted {
		out.Session = record
	}
	return out, err
}

func (*phoneSignupVerifyExecution) RecoverIssue(context.Context, session.IssueRequest) (session.IssueExecution, error) {
	return session.IssueExecution{}, ErrInvalidCommand
}

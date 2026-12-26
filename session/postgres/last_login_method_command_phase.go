package postgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// Every mutation and its receipt are in the same Work. The phase owns neither
// a second effect journal nor a way to restore erased preferences on recovery.
type lastLoginCommandPhase struct {
	owner        *LastLoginMethodPreferenceExecutor
	request      session.LastLoginMethodPreference
	input        session.LastLoginMethodPreferenceSpec
	registration kernel.FeatureRegistration
	command      identity.Command
	key          session.CSRFKey
}

const lastLoginCommandSubject = "user"

func (p *lastLoginCommandPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "session.last-login-method-preference", Version: 1}
}

func (p *lastLoginCommandPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.registration.Operation}
}

func lastLoginPreferenceLifecycle(operation identity.FeatureOperation) kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: operation.OperationID + ".v1"}
}

func mapLastLoginPreference(input session.LastLoginMethodPreferenceSpec) (identity.Command, error) {
	source, err := input.Source.Bindings()
	if err != nil {
		return identity.Command{}, session.ErrInvalidSessionCommand
	}
	operation, ok := input.Kind.Operation()
	if !ok || input.Binding.ValidateFor(operation) != nil || source.TenantID != input.Binding.TenantID || source.UserID != input.Binding.UserID || !scopeID(input.Namespace) || !scopeID(input.NoticeVersion) {
		return identity.Command{}, session.ErrInvalidSessionCommand
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: input.Binding, Operation: operation,
		Fields: []identity.FeatureField{
			{Name: "privacy.namespace", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: input.Namespace}},
			{Name: "privacy.notice-version", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: input.NoticeVersion}},
			{Name: "source.session-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: source.SessionID}},
			{Name: "source.session-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: source.Version}},
		},
	})
}

func (p *lastLoginCommandPhase) plan(registry *kernel.ContributorRegistry, now time.Time) (kernel.CommandPlan, error) {
	binding, operation := p.input.Binding, p.registration.Operation
	user := string(binding.UserID)
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, session.ErrUnavailable
	}
	seed, err := builder.Build(audit.RecordInput{
		OccurredAt: now, Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)},
		Subject: audit.SubjectInput{Type: lastLoginCommandSubject, ID: user},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{
			"command.id": string(binding.CommandID), "aggregate.type": lastLoginCommandSubject, "aggregate.id": user,
			"aggregate.before_version": "0", "aggregate.after_version": "0", "retention.class": "protected",
		},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, operation, lastLoginCommandSubject, seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	lifecycle := lastLoginPreferenceLifecycle(operation)
	return kernel.CommandPlan{
		Contributors: registry.Descriptors(), Feature: &p.registration, SubjectType: lastLoginCommandSubject, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1,
			BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: p.owner.execution.AuditRetentionVersion,
			MaxRecordBytes: 16384, MaxAggregateBytes: 16384}},
	}, nil
}

func (p *lastLoginCommandPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != p.registration ||
		plan.SubjectType != lastLoginCommandSubject || plan.Lifecycle == nil || *plan.Lifecycle != lastLoginPreferenceLifecycle(p.registration.Operation) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *lastLoginCommandPhase) checkTime(ctx context.Context, w kernel.Work, command identity.Command) (time.Time, error) {
	binding, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || command != p.command || binding != p.input.Binding || feature != p.registration || lifecycle != lastLoginPreferenceLifecycle(feature.Operation) {
		return time.Time{}, identity.ForbiddenError{}
	}
	if p.request.Validate(p.owner.sessions, p.owner.execution.Clock.Now()) != nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return time.Time{}, err
	}
	until := p.request.ValidUntil()
	if !sessionReadTime(now) || !now.Before(until) || beyondObservationCeiling(until, now) {
		return time.Time{}, identity.ForbiddenError{}
	}
	return now.UTC(), nil
}

func (p *lastLoginCommandPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireSource(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	now, err := p.checkTime(ctx, w, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.writePreference(ctx, w, now); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.registration.Operation}, nil
}

func (p *lastLoginCommandPhase) requireSource(ctx context.Context, w kernel.Work) error {
	source, err := p.input.Source.Bindings()
	if err != nil {
		return err
	}
	directory, credential, policy, err := p.owner.sourceAdmission(p.input.Source, p.input.Binding)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveUserAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if p.owner.passwordTOTP && p.input.Source.MFAAuthentication() != (session.MFAAuthentication{}) {
		factor, err := p.input.Source.MFAAuthentication().Bindings()
		if err != nil {
			return err
		}
		if err := requireSessionMFAFactor(ctx, w, p, source.UserID, factor); err != nil {
			return err
		}
	}
	if p.owner.passwordTOTP && source.Authentication.Kind == session.AuthenticationTrustedDevice {
		device, err := p.input.Source.TrustedDeviceAuthentication().Bindings()
		if err != nil {
			return identity.ForbiddenError{}
		}
		if err := mfapg.RequireTOTPSessionFactor(ctx, w, p, source.UserID, device.FactorID, mfapg.TOTPSessionFactorState{EnrollmentVersion: device.EnrollmentVersion, AuthorityVersion: device.FactorAuthorityVersion}); err != nil {
			return err
		}
	}
	return RequireCSRF(ctx, w, p.owner.execution.Repository, p.input.Source, p.request.CSRFToken(), p.key)
}

func (p *lastLoginCommandPhase) writePreference(ctx context.Context, w kernel.Work, now time.Time) error {
	schema, b := p.owner.native.schema, p.input.Binding
	args := []any{string(b.TenantID), string(b.UserID), p.input.Namespace, p.input.NoticeVersion}
	var query string
	switch p.input.Kind {
	case session.LastLoginMethodOptIn:
		query = lastLoginMethodOptInSQL(schema)
		args = append(args, now.Format(storedTimeLayout))
	case session.LastLoginMethodWithdraw:
		query = lastLoginMethodWithdrawSQL(schema)
	case session.LastLoginMethodClear:
		query = lastLoginMethodClearSQL(schema)
		args = append(args, now.Format(storedTimeLayout))
	default:
		return session.ErrInvalidSessionCommand
	}
	affected, err := w.Exec(ctx, query, args...)
	if err != nil {
		return readError(ctx, err)
	}
	if affected > 1 {
		return session.ErrUnavailable
	}
	return nil
}

func (p *lastLoginCommandPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	// Admission locks persist through commit; recheck the non-renewable clocks
	// after the coordinator finishes the required audit, outbox and journal writes.
	_, err := p.checkTime(ctx, w, command)
	return err
}

func (p *lastLoginCommandPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	_, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || feature != p.registration || lifecycle != lastLoginPreferenceLifecycle(feature.Operation) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// Recovery owns a newer journal generation. All preference effects belong
	// to the original journal transaction, and no separate effect could have
	// committed while that generation remained nonterminal.
	return kernel.RecoveryNotCommitted, nil
}

var _ kernel.FeatureCommitContributor = (*lastLoginCommandPhase)(nil)

package reference

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	policy "github.com/faustbrian/go-authorization/v3/postgres"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// Invocation-local state belongs to one synchronous native command. The
// existing coordinator owns every transaction and its only durable journal.
type trustedDeviceUsePhase struct {
	state           *passwordTrustedDeviceUseState
	request         MFATrustedDeviceUseRequest
	input           *magicTOTPInput
	metadata        mfapg.TrustedDeviceCompletionMetadata
	mapped, command identity.Command
	counter         kernel.CommandCounterPlan
	admission       risk.ProtectedProviderAdmission
	native          mfapg.TrustedDeviceCompletionInput
	receipt         sessionpg.TrustedDeviceCompletionReceipt
	registry        *kernel.ContributorRegistry
	coordinator     *kernel.Coordinator
	issuer          *session.SessionIssuer
	delivery        *trustedDeviceUseDelivery
	prepared        session.PreparedIssuance
	applied         bool
}

func (*trustedDeviceUsePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func (*trustedDeviceUsePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{trustedDeviceUseOperation()}
}

func (p *trustedDeviceUsePhase) compose() error {
	a, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return err
	}
	l, err := lifecyclepg.NewContributor()
	if err != nil {
		return err
	}
	base := p.state.base
	p.registry, err = kernel.NewContributorRegistry([]kernel.Contributor{base.directory, a, l, p, base.counters, capabilitypg.NewParticipant()})
	if err != nil {
		return err
	}
	p.coordinator, err = kernel.NewCoordinator(base.pool, p.registry, base.config.Coordinator)
	if err != nil {
		return err
	}
	p.delivery = &trustedDeviceUseDelivery{}
	p.issuer, err = session.NewTrustedDeviceSessionIssuerWithCSRF(p.delivery, base.config.SessionIssuer, base.config.CSRF)
	return err
}

func (p *trustedDeviceUsePhase) completion() (kernel.MFACompletionPlan, error) {
	if p == nil || p.state == nil || p.input == nil || p.input.passwordPrimary == nil || p.input.historical != nil {
		return kernel.MFACompletionPlan{}, invalidTrustedDeviceUse()
	}
	digest, err := p.input.continuation.ScopeDigest()
	if err != nil {
		return kernel.MFACompletionPlan{}, err
	}
	c := p.input.scope
	return kernel.MFACompletionPlan{ID: identity.CommandID(c.ID), UserID: p.input.userID(), ScopeDigest: digest, PolicyVersion: c.PolicyVersion, FactorVersion: c.FactorVersion, ContinuationVersion: c.Version}, nil
}

func (p *trustedDeviceUsePhase) ValidateMFACompletion(command identity.Command, child kernel.CapabilityPlan, completion kernel.MFACompletionPlan) error {
	expected, err := p.completion()
	if err != nil || command == (identity.Command{}) || command != p.mapped && command != p.command || child != p.input.child || completion != expected {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *trustedDeviceUsePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || plan.Feature == nil || plan.Feature.Contributor != p.Descriptor() || plan.Feature.Operation != trustedDeviceUseOperation() {
		return invalidTrustedDeviceUse()
	}
	if plan.MFACompletion == nil || plan.Capability == nil || plan.SubjectType != "authentication_attempt" || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: "session.created.v1"}) {
		return invalidTrustedDeviceUse()
	}
	if plan.OTP != nil || plan.CapabilityIssuance != nil || plan.MFAContinuation != nil || plan.MagicLinkRegistration != nil || plan.RiskEvidence != nil || plan.Delivery != nil {
		return invalidTrustedDeviceUse()
	}
	if plan.CommandCounters == nil || *plan.CommandCounters != p.counter {
		return invalidTrustedDeviceUse()
	}
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if code || recovery {
		return identity.ForbiddenError{}
	}
	return p.ValidateMFACompletion(command, *plan.Capability, *plan.MFACompletion)
}

func (p *trustedDeviceUsePhase) declaration() (kernel.CommandPlan, error) {
	completion, err := p.completion()
	if err != nil || p.registry == nil {
		return kernel.CommandPlan{}, invalidTrustedDeviceUse()
	}
	f, _ := p.input.command.Feature()
	b := f.Binding
	actor := audit.ActorService
	if b.ActorKind == authorization.SubjectUser {
		actor = audit.ActorHuman
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	const subject = "authentication_attempt"
	seed, err := builder.Build(audit.RecordInput{
		OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: actor, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: b.AnonymousFlowID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{
			"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.AnonymousFlowID,
			"aggregate.before_version": "0", "aggregate.after_version": "0", "retention.class": "protected",
		},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, f.Operation, subject, seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	child, counter := p.input.child, p.counter
	return kernel.CommandPlan{
		Contributors: p.registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: f.Operation},
		SubjectType: subject, MFACompletion: &completion, Capability: &child, CommandCounters: &counter,
		Lifecycle: &kernel.LifecyclePlan{EventType: "session.created.v1"},
		Audits: []kernel.AuditPlan{{
			EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1,
			MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest,
		}},
	}, nil
}

func (p *trustedDeviceUsePhase) browser(ctx context.Context, now time.Time) error {
	if ctx == nil || p == nil || p.input == nil {
		return invalidTrustedDeviceUse()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c := p.input.scope
	f, err := p.input.flow.Bindings()
	if err != nil {
		return err
	}
	// The password-primary continuation and the pre-auth flow are stamped by
	// the application clock; now is database time in kernel work.
	if now, err = p.input.flow.DeadlineInstant(now, c.IssuedAt); err != nil || !continuationCurrent(now, c.ExpiresAt, c.PrimaryProofExpiresAt) {
		return identity.ForbiddenError{}
	}
	token, err := session.ParseToken(p.request.Cookie.Token())
	if err != nil {
		return identity.ForbiddenError{}
	}
	digest, err := token.PreAuthDigest(p.state.base.config.CookieKeys[f.Cookie.KeyVersion], f.Binding)
	if err != nil || p.input.flow.Check(now, f.Binding, digest) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *trustedDeviceUsePhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p == nil || p.input == nil || command != p.mapped && command != p.command {
		return invalidTrustedDeviceUse()
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if err = p.browser(ctx, now); err != nil {
		return err
	}
	base := p.state.base
	if err = sessionpg.RequireMFAConsumedPreAuth(ctx, w, p, command, base.config.Session, p.input.flow, p.input.passwordPrimary.CommandID); err != nil {
		return err
	}
	directory := kernel.DirectoryAuthorityAdmission{Query: kernel.DirectoryAuthorityQuery{GlobalAuthorityID: base.config.Profile.GlobalAuthorityID, TenantID: p.request.TenantID}, GlobalVersion: p.input.directory.GlobalVersion, TenantVersion: p.input.directory.TenantVersion}
	if err = w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if err = w.RequireRecipient(ctx, p, p.input.recipient); err != nil {
		return err
	}
	credential, err := p.input.passwordCredential()
	if err != nil {
		return err
	}
	if _, err = w.RequireRecipientCredential(ctx, p, p.input.recipient, credential); err != nil {
		return err
	}
	scope := policy.AuthorityScope{TenantID: authorization.TenantID(p.request.TenantID), SubjectID: authorization.SubjectID(p.input.userID()), PolicyNamespace: base.config.Profile.PolicyNamespace}
	return policy.RequireAuthority(ctx, w, scope, p.input.policy.Version, base.config.MaximumDuration)
}

func (p *trustedDeviceUsePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if command == (identity.Command{}) || command != p.command {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	receipt, custody, err := p.state.effect.Apply(ctx, w, p, command, p.input.recipient, p.input.continuation, p.native)
	if err == nil {
		p.receipt, p.applied = custody, true
	}
	return receipt, err
}

func (p *trustedDeviceUsePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p == nil || !p.applied || command != p.command {
		return identity.ForbiddenError{}
	}
	// This native custody check runs after required audit and lifecycle effects,
	// at the coordinator's last protected commit boundary, not just after Apply.
	return p.receipt.Check(ctx, w, p, command)
}

func (p *trustedDeviceUsePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil || p.state == nil || p.state.effect == nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return p.state.effect.Recover(ctx, w, p)
}

var _ kernel.MFACompletionContributor = (*trustedDeviceUsePhase)(nil)

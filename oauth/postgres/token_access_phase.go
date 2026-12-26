package postgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// #nosec G101 -- audit event name, not a credential.
const providerAccessTokenAuditEvent = "identity.oauth.access_token_disclosed"

type providerAccessTokenPhase struct {
	service  *ProviderAccessTokenService
	request  ProviderAccessTokenRequest
	observed session.GetResult
	caller   authorization.DecisionContext
	started  time.Time
	input    *providerAccessTokenInput
	command  identity.Command
	plan     kernel.CommandPlan
}

var _ kernel.FeatureCommitContributor = (*providerAccessTokenPhase)(nil)
var _ kernel.RequestKeyPreparationContributor = (*providerAccessTokenPhase)(nil)

func (*providerAccessTokenPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.OAuthAccountAccessTokenRegistration().Contributor
}
func (*providerAccessTokenPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.OAuthAccountAccessTokenRegistration().Operation}
}

func (p *providerAccessTokenPhase) commandForOriginalSession() (identity.Command, error) {
	if p.input == nil {
		return identity.Command{}, identity.ForbiddenError{}
	}
	original, err := p.input.originalSession()
	if err != nil || !p.service.link.possesses(p.input.binding().TenantID, p.request.Session, p.request.CSRFToken, original) {
		return identity.Command{}, identity.ForbiddenError{}
	}
	fields, err := p.input.commandFields()
	if err != nil {
		return identity.Command{}, err
	}
	return identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.input.binding(), Operation: kernel.OAuthAccountAccessTokenRegistration().Operation, Fields: fields}, p.request.Session)
}

func (p *providerAccessTokenPhase) declaration(ctx context.Context, owners []kernel.ContributorDescriptor) (kernel.CommandPlan, error) {
	auditing, err := providerAccessTokenAudit(ctx, p.input.binding(), p.input.Started, p.input.GrantVersion, p.service.link.config().AuditRetentionPolicyVersion)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	feature := kernel.OAuthAccountAccessTokenRegistration()
	return kernel.CommandPlan{Contributors: owners, Feature: &feature, SubjectType: "account", Audits: []kernel.AuditPlan{auditing}, OAuthAccountAccessTokenGeneration: p.input.GrantVersion}, nil
}

func providerAccessTokenAudit(ctx context.Context, b identity.CommandBinding, at time.Time, generation, retention uint64) (kernel.AuditPlan, error) {
	invalid := identity.InvalidInputError{Field: "oauth_token_access_audit"}
	if generation == 0 || retention == 0 {
		return kernel.AuditPlan{}, invalid
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return "oauth-access-declaration", nil }})
	if err != nil {
		return kernel.AuditPlan{}, invalid
	}
	record, err := builder.Build(audit.RecordInput{
		Action: providerAccessTokenAuditEvent, OccurredAt: at, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "account", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "retention.class": "protected",
			"aggregate.type": "account", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(generation, 10), "aggregate.after_version": strconv.FormatUint(generation, 10)},
	})
	if err != nil {
		return kernel.AuditPlan{}, invalid
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"identity.profile", "command.id", "retention.class", "aggregate.type", "aggregate.id", "aggregate.before_version", "aggregate.after_version"}})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	record, err = redactor.Redact(ctx, record)
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, kernel.OAuthAccountAccessTokenRegistration().Operation, "account", record)
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	return kernel.AuditPlan{EventType: providerAccessTokenAuditEvent, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: retention,
		RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}, nil
}

func (p *providerAccessTokenPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p.input == nil || command != p.command {
		return identity.ForbiddenError{}
	}
	if plan.Feature != nil && (*plan.Feature != kernel.OAuthAccountAccessTokenRegistration() || plan.SubjectType != "account" || plan.OAuthAccountAccessTokenGeneration != p.input.GrantVersion || plan.Lifecycle != nil ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != providerAccessTokenAuditEvent || plan.Audits[0].RetentionClass != "protected") {
		return identity.InvalidInputError{Field: "oauth_token_access_plan"}
	}
	return nil
}

func (p *providerAccessTokenPhase) requireCurrent(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	b, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || p.input == nil || b != p.input.binding() || feature != kernel.OAuthAccountAccessTokenRegistration() || lifecycle != (kernel.LifecyclePlan{}) {
		return identity.ForbiddenError{}
	}
	original, err := p.input.originalSession()
	if err != nil || !p.service.link.possesses(b.TenantID, p.request.Session, p.request.CSRFToken, original) {
		return identity.ForbiddenError{}
	}
	cfg := p.service.link.config()
	directory, credential, policy, err := sessionpg.OriginalSessionAdmission(cfg.Session.Profile, original, b)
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
	if err := sessionpg.RequireSession(ctx, w, cfg.Session.Repository, original); err != nil {
		return err
	}
	if _, err := w.RequireOAuthAccountAccessToken(ctx, p, command, p.input.account()); err != nil {
		return err
	}
	// Retain the same token-row share lock through the coordinator's commit.
	// Only ciphertext and its previously authenticated commitment enter Work;
	// credential construction and disclosure remain outside durability callbacks.
	rows, err := w.Query(ctx, providerRefreshVaultReadSQL(cfg.Schema)+" FOR SHARE", string(b.TenantID), string(b.UserID), b.RecordID)
	if err != nil {
		return err
	}
	if !rows.Next() {
		readErr := rows.Err()
		rows.Close()
		if readErr != nil {
			return identity.UnavailableError{}
		}
		return identity.ForbiddenError{}
	}
	grant, err := scanProviderRefreshVault(rows, b.TenantID, b.UserID, p.input.Account.ID)
	defer clear(grant.Ciphertext)
	extra := rows.Next()
	readErr := rows.Err()
	rows.Close()
	if err != nil || readErr != nil {
		return identity.UnavailableError{}
	}
	if extra || !p.input.matchesGrant(grant) {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil || !p.input.validAcross(now.UTC()) {
		return identity.ForbiddenError{}
	}
	lifetime, err := original.LifetimeAcross(now.UTC())
	if err != nil || !lifetime.Fresh {
		return identity.ForbiddenError{}
	}
	return identity.CallerCause(ctx)
}

func (p *providerAccessTokenPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.ValidateFeatureCommand(command, kernel.CommandPlan{}); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireCurrent(ctx, w, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.OAuthAccountAccessTokenRegistration().Operation, BeforeVersion: p.input.GrantVersion, AfterVersion: p.input.GrantVersion}, nil
}

func (p *providerAccessTokenPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.ValidateFeatureCommand(command, kernel.CommandPlan{}); err != nil {
		return err
	}
	return p.requireCurrent(ctx, w, command)
}

func (p *providerAccessTokenPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || p.input == nil || b != p.input.binding() || feature != kernel.OAuthAccountAccessTokenRegistration() || lifecycle != (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	// This participant owns no durable mutation or secret/result projection.
	// The independently enlisted audit owner and kernel journal prove their own
	// effects; current vault state can never reconstruct a committed receipt.
	return kernel.RecoveryNotCommitted, nil
}

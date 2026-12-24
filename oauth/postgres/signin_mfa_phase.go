package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// oauthMFAChallengePhase is the native owner of the identity.oauth.mfa-challenge
// command that follows a signin's sealed mfa-required output. It runs only
// from the callback or signin-token completion, never as a public route.
type oauthMFAChallengePhase struct {
	service      *SigninCompletionService
	signin       *signinCallbackPhase
	output       signupRefusalOutput
	generation   uint64
	wire         []byte
	command      identity.Command
	continuation mfa.PartialAuthContinuation
	prepared     capabilitypg.PreparedIssuance
}

var _ kernel.OAuthMFAChallengeContributor = (*oauthMFAChallengePhase)(nil)

func (*oauthMFAChallengePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.OAuthMFAChallengeDescriptor()
}

func (*oauthMFAChallengePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.OAuthMFAChallengeOperation()}
}

func (p *oauthMFAChallengePhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: kernel.OAuthMFAChallengeOperation()}
}

func (p *oauthMFAChallengePhase) matches(c identity.Command) bool {
	if p == nil || p.service == nil || p.service.mfa == nil || p.signin == nil || c == (identity.Command{}) || c != p.command {
		return false
	}
	f, ok := c.Feature()
	signin, signinOK := p.signin.original.Feature()
	cookie, preauth := c.PreAuthCookie()
	return ok && signinOK && preauth && cookie.Token() == p.signin.request.FlowCookie.Token() && f.Operation == kernel.OAuthMFAChallengeOperation() && validOAuthMFAChallengeBinding(signin.Binding, f.Binding)
}

func (p *oauthMFAChallengePhase) scope() (kernel.MFAContinuationPlan, error) {
	s, err := p.continuation.Bindings()
	if err != nil {
		return kernel.MFAContinuationPlan{}, err
	}
	d, err := p.continuation.ScopeDigest()
	if err != nil {
		return kernel.MFAContinuationPlan{}, err
	}
	return kernel.MFAContinuationPlan{ID: identity.CommandID(s.ID), UserID: identity.UserID(s.SubjectID), ScopeDigest: d, PolicyVersion: s.PolicyVersion, FactorVersion: s.FactorVersion, IssuedAt: s.IssuedAt, ExpiresAt: s.ExpiresAt}, nil
}

// ValidateOAuthMFAChallenge binds the frozen declaration to this signin's
// sealed output: its verified user, factor generation and digest.
func (p *oauthMFAChallengePhase) ValidateOAuthMFAChallenge(c identity.Command, m kernel.MFAContinuationPlan) error {
	if !p.matches(c) {
		return identity.ForbiddenError{}
	}
	expected, err := p.scope()
	s, serr := p.continuation.Bindings()
	digest := sha256.Sum256(p.wire)
	if err != nil || serr != nil || m != expected || p.output.Reason != preparationRefusalMFA || m.UserID != p.output.User || m.FactorVersion != p.output.FactorVersion ||
		s.PrimaryProofDigest != digest || s.OAuthCommandID == "" || string(s.SourcePreAuthID) != p.signinBinding().AnonymousFlowID {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *oauthMFAChallengePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if !p.matches(c) || plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != "authentication_attempt" || plan.MFAContinuation == nil || plan.Capability != nil ||
		plan.CapabilityIssuance == nil || len(plan.CapabilityIssuance.Grants) != 1 || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: "mfa.challenge.created.v1", AfterVersion: 1}) || len(plan.Audits) != 1 {
		return identity.ForbiddenError{}
	}
	if err := p.ValidateOAuthMFAChallenge(c, *plan.MFAContinuation); err != nil {
		return err
	}
	metadata, err := p.prepared.Plan()
	if err != nil || metadata.MFAContinuationUserID != p.output.User || len(metadata.Grants) != 1 || metadata.Grants[0] != plan.CapabilityIssuance.Grants[0] {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *oauthMFAChallengePhase) signinBinding() identity.CommandBinding {
	f, _ := p.signin.original.Feature()
	return f.Binding
}

func (p *oauthMFAChallengePhase) coordinator() (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	a, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	l, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	s := p.service
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.start.directory, a, l, p, s.mfa.issuer})
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinator(s.start.pool, registry, s.start.config.Coordinator)
	return c, registry, err
}

func (p *oauthMFAChallengePhase) plan(c *kernel.Coordinator, registry *kernel.ContributorRegistry, now time.Time) (kernel.CommandPlan, error) {
	f, _ := p.command.Feature()
	b, op := f.Binding, f.Operation
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "authentication_attempt", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "authentication_attempt", "aggregate.id": b.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "authentication_attempt", seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	challenge, err := p.scope()
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	issued, err := p.prepared.Plan()
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	feature := p.registration()
	return c.PrepareCommandPlan(b, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &feature, SubjectType: "authentication_attempt", Lifecycle: &kernel.LifecyclePlan{EventType: "mfa.challenge.created.v1", AfterVersion: 1}, MFAContinuation: &challenge, CapabilityIssuance: &issued, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: p.service.start.config.AuditRetentionPolicyVersion, RetentionClass: "protected", BindingDigest: digest}}})
}

// requireOrigin re-reads the signin journal in this Work and authenticates
// its retained sealed output: the signin ended through the refusal terminal,
// its retained output and generation are the ones this challenge froze, the
// output opens under that exact original signin (and so its browser flow),
// and it names this continuation's user and factor generation.
func (p *oauthMFAChallengePhase) requireOrigin(ctx context.Context, w kernel.Work, m kernel.MFAContinuationPlan) error {
	signin := p.signinBinding()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(signin.CommandID))
	if err != nil || len(raw) != 16 {
		return identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, `SELECT preparation_ciphertext_generation::text,preparation_ciphertext FROM identity.commands
WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3 AND state='aborted' AND terminal_class='denied'
AND preparation_ciphertext IS NOT NULL AND preparation_ciphertext_generation=generation FOR SHARE`, string(signin.TenantID), signin.OperationID, raw)
	if err != nil {
		return err
	}
	var generation string
	var wire []byte
	matched := rows.Next() && rows.Scan(&generation, &wire) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	defer clear(wire)
	if !matched || generation != strconv.FormatUint(p.generation, 10) || !bytes.Equal(wire, p.wire) {
		return identity.ForbiddenError{}
	}
	output, err := p.signin.openRefusalOutput(ctx, p.generation, wire)
	if err != nil || output != p.output || output.Reason != preparationRefusalMFA || output.User != m.UserID || output.FactorVersion != m.FactorVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *oauthMFAChallengePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if !p.matches(c) {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	m, err := w.OAuthMFAChallenge(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireOrigin(ctx, w, m); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.checkTime(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requirePolicy(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	s := p.service
	flow := p.signin.flow.original
	if err := sessionpg.ReserveOAuthMFAChallengePreAuth(ctx, w, p, c, s.start.config.Session, flow); err != nil {
		return identity.FeatureReceipt{}, err
	}
	// Persistence re-locks the enrolled factor generation and refuses if it
	// moved since the signin sealed its output.
	if err := mfapg.PersistOAuthContinuation(ctx, w, p, c, p.continuation); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := s.mfa.issuer.Stage(ctx, w, p.prepared); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := sessionpg.FinalizeOAuthMFAChallengePreAuth(ctx, w, p, c, s.start.config.Session, flow); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.checkTime(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	// The record-required challenge creates its record at version 1.
	return identity.FeatureReceipt{Operation: kernel.OAuthMFAChallengeOperation(), AfterVersion: 1}, nil
}

// requirePolicy re-locks the authorization generation the signin sealed and
// refuses if it moved.
func (p *oauthMFAChallengePhase) requirePolicy(ctx context.Context, w kernel.Work) error {
	b := p.signinBinding()
	scope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(b.TenantID), SubjectID: authorization.SubjectID(p.output.User), PolicyNamespace: p.service.config.PolicyNamespace}
	return authoritypg.RequireAuthority(ctx, w, scope, p.output.PolicyVersion, p.service.start.config.MaximumDuration)
}

func (p *oauthMFAChallengePhase) checkTime(ctx context.Context, w kernel.Work) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return p.checkAt(now)
}

// checkAt keeps the challenge inside its continuation window and the
// original browser's custody: the same flow, cookie, origin and callback.
func (p *oauthMFAChallengePhase) checkAt(now time.Time) error {
	s, err := p.continuation.Bindings()
	if err != nil || now.Before(s.IssuedAt) || !now.Before(s.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	signin := p.signin
	v := signin.flow.binding
	spec, err := signin.flow.original.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	return p.service.start.checkSigninCallbackBrowser(signinBrowserScope{Tenant: signin.request.TenantID, FlowID: spec.Binding.ID, Cookie: signin.request.FlowCookie, Remember: spec.Binding.Intent.Remember, Origin: signin.request.Origin, Callback: v.Input.Callback}, v, signin.flow.original, now)
}

func (p *oauthMFAChallengePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if !p.matches(c) {
		return identity.ForbiddenError{}
	}
	if err := p.checkTime(ctx, w); err != nil {
		return err
	}
	s, err := p.continuation.Bindings()
	if err != nil {
		return err
	}
	if err := mfapg.RequireOAuthChallengeFactors(ctx, w, p, c, p.output.User, p.output.FactorVersion, s.AllowedMethods); err != nil {
		return err
	}
	if err := p.requirePolicy(ctx, w); err != nil {
		return err
	}
	// Authority IO must not extend the original browser or continuation window.
	return p.checkTime(ctx, w)
}

func (p *oauthMFAChallengePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil || p.service == nil || ctx == nil {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	return mfapg.RecoverOAuthContinuation(ctx, w, p)
}

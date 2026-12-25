package passwordpostgres

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// passwordCompromiseAudit is the v1 security-event audit action of a password
// compromise; password.compromised.v1 is its lifecycle event.
const (
	passwordCompromiseAudit = "identity.password.mark_compromised"
	passwordCompromiseEvent = "password.compromised.v1"
)

// PasswordCompromiseOperation is the kernel credential-compromise operation
// an operator runs against one user's password. It has no HTTP route: v1 lists
// no operation for it, only the identity.password.mark_compromised security
// event and the password_compromise lifecycle cascade.
func PasswordCompromiseOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.mark-compromised", SchemaID: "identity.password.mark-compromised.admin-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired}
}

// PasswordCompromiseConfig selects the native password compromise owner. The
// coordinator's admission policy authorizes each caller on the target user,
// and its query policy authorizes Recover. Install the kernel
// CredentialCompromiseMigrationSource, audit and outbox histories before use.
// Construction performs no IO.
type PasswordCompromiseConfig struct {
	Repository  Config
	Coordinator kernel.CoordinatorConfig
	PolicyID    string
	// Cascade is the v1 password compromise cascade policy each compromise
	// binds and admits in its own commit. Install the kernel
	// PasswordCompromiseCascadeMigrationSource before use.
	Cascade kernel.PasswordCompromiseCascadePolicy
}

// PasswordCompromiseRequest marks one user's current password compromised.
// The expected versions identify the exact password and user authority the
// operator decided on; a changed password is refused. CommandID is an
// explicit command: retain it for Recover after an unknown outcome, never
// resubmit it. Reason is the operator's justification, bound into the frozen
// command; it is not an audit attribute, because the kernel's protected audit
// profile admits a reason only for the administrator password set. Caller is
// the trusted server-side decision context of the operator (a user or
// service account).
type PasswordCompromiseRequest struct {
	TenantID                                                                 identity.TenantID
	UserID                                                                   identity.UserID
	CommandID                                                                identity.CommandID
	ExpectedUserVersion, ExpectedCredentialVersion, ExpectedAuthorityVersion uint64
	Reason                                                                   string
	Caller                                                                   authorization.DecisionContext
}

// PasswordCompromiseResult is the committed successor metadata: the disabled
// password reference's version and the user's credential authority version.
type PasswordCompromiseResult struct {
	CommandID         identity.CommandID
	Outcome           identity.CommitOutcome
	CredentialVersion uint64
	AuthorityVersion  uint64
	// CascadeID names the pending password compromise cascade the commit
	// started; its consumers clean up and notify asynchronously.
	CascadeID identity.CascadeID
}

// PasswordCompromiseService disables a user's password and advances its
// version, the user version and the user's credential authority in one
// coordinator Work, with the password.compromised.v1 event and the protected
// identity.password.mark_compromised audit record. Password sign-in is then
// refused and every authority bound to the old credential version is denied;
// the normal reset journey re-enables the password. It never sets, resets or
// enables a password itself.
type PasswordCompromiseService struct {
	pool       *database.Pool
	repository *Repository
	c          PasswordCompromiseConfig
}

// NewPasswordCompromiseService freezes the configuration without IO.
func NewPasswordCompromiseService(pool *database.Pool, c PasswordCompromiseConfig) (*PasswordCompromiseService, error) {
	if c.Coordinator.AdmissionPolicy == nil || c.Coordinator.QueryPolicy == nil || !reauthenticationText(c.PolicyID, 128) {
		return nil, password.ErrPasswordWork
	}
	if _, err := kernel.PasswordCompromiseCascadePolicyField(c.Cascade); err != nil {
		return nil, password.ErrPasswordWork
	}
	repository, err := NewRepository(pool, c.Repository)
	if err != nil {
		return nil, err
	}
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	a, q := *c.Coordinator.AdmissionPolicy, *c.Coordinator.QueryPolicy
	c.Coordinator.AdmissionPolicy, c.Coordinator.QueryPolicy = &a, &q
	s := &PasswordCompromiseService{pool: pool, repository: repository, c: c}
	if _, _, err := s.coordinator(&passwordCompromisePhase{service: s}); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *PasswordCompromiseService) coordinator(phase *passwordCompromisePhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	directory, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: s.c.Repository.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, audits, outbox, phase})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.c.Coordinator)
	return coordinator, registry, err
}

// compromiseActor accepts a user or service-account operator; the binding
// records which, and the audit actor follows it.
func compromiseActor(caller authorization.DecisionContext) (identity.ActorID, authorization.SubjectKind, bool) {
	kind := caller.Request.Subject.Kind
	if kind != authorization.SubjectUser && kind != authorization.SubjectServiceAccount {
		return "", "", false
	}
	return identity.ActorID(caller.Request.Subject.ID), kind, caller.Request.Subject.ID != ""
}

func (s *PasswordCompromiseService) authorize(ctx context.Context, caller authorization.DecisionContext, b identity.CommandBinding) error {
	actor, kind, ok := compromiseActor(caller)
	if caller.Validate() != nil || !ok || caller.Request.Tenant != authorization.TenantID(b.TenantID) || actor != b.ActorID || kind != b.ActorKind {
		return identity.ForbiddenError{}
	}
	p := s.c.Coordinator.AdmissionPolicy
	dc := caller.Clone()
	dc.PolicyRevision = authorization.Revision(p.PolicyVersion)
	dc.Request.Action = authorization.Action(b.OperationID)
	dc.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}
	dc.Request.Environment.Time = p.Clock.Now().UTC()
	decision, err := p.Authorization.Decide(ctx, dc)
	if identity.CallerCause(ctx) != nil {
		return identity.CallerCause(ctx)
	}
	// A Decide error or a decision from another revision is an outage, not a Deny.
	if err != nil || decision.Revision != dc.PolicyRevision {
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow {
		return identity.ForbiddenError{}
	}
	return nil
}

func validPasswordCompromiseRequest(r PasswordCompromiseRequest) bool {
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return false
	}
	return r.TenantID != "" && r.UserID != "" && r.ExpectedUserVersion > 0 && r.ExpectedCredentialVersion > 0 && r.ExpectedAuthorityVersion > 0 &&
		r.Reason != "" && len(r.Reason) <= 1024 && utf8.ValidString(r.Reason)
}

// MarkCompromised authorizes the operator on the target user, requires the
// user's current enabled password at exactly the expected versions and
// commits the compromise. A changed, absent or already compromised password
// and a denied caller are refused without effects; a resubmitted command
// conflicts.
func (s *PasswordCompromiseService) MarkCompromised(ctx context.Context, r PasswordCompromiseRequest) (out PasswordCompromiseResult, err error) {
	if ctx == nil || s == nil || s.repository == nil {
		return out, password.ErrPasswordWork
	}
	if !validPasswordCompromiseRequest(r) {
		return out, identity.InvalidInputError{Field: "password_compromise"}
	}
	ctx, stop := context.WithTimeout(ctx, s.c.Repository.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
			if out.CommandID != "" {
				out.Outcome = identity.CommitOutcomeUnknown
			}
		}
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			out.CredentialVersion, out.AuthorityVersion = 0, 0
		}
	}()
	actor, kind, _ := compromiseActor(r.Caller)
	op := PasswordCompromiseOperation()
	b := identity.CommandBinding{CommandID: r.CommandID, TenantID: r.TenantID, UserID: r.UserID, ActorID: actor, ActorKind: kind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.c.PolicyID, PolicyVersion: s.c.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(r.CommandID)}
	if err := s.authorize(ctx, r.Caller, b); err != nil {
		return out, err
	}
	material, err := s.repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: r.TenantID, SubjectID: r.UserID})
	if err != nil {
		if errors.Is(err, password.ErrCredentialAbsent) {
			return out, identity.ForbiddenError{}
		}
		return out, err
	}
	a := material.Authority()
	b.RecordID = string(a.Credential.ID)
	phase := &passwordCompromisePhase{service: s, intent: kernel.CredentialCompromiseIntent{Credential: a.Credential, ExpectedUserVersion: a.User.Version, ExpectedAuthorityVersion: a.AuthorityVersion}}
	coordinator, registry, err := s.coordinator(phase)
	if err != nil {
		return out, err
	}
	caller := r.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.c.Coordinator.QueryPolicy.PolicyVersion)
	caller.Request.Action = authorization.Action(op.OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(r.UserID)}
	admitted, err := coordinator.ObserveCommandAdmission(ctx, keyedFirstPasswordQuery(b), caller)
	if err != nil {
		return out, err
	}
	// A resubmitted command conflicts before the password's current state is
	// judged: its own commit has already changed that state.
	if admitted.Validate() != nil || !admitted.Absent {
		return PasswordCompromiseResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeConflict}, identity.ConflictError{CommandID: r.CommandID}
	}
	if !a.Enabled || a.User.Version != r.ExpectedUserVersion || a.Credential.Version != r.ExpectedCredentialVersion || a.AuthorityVersion != r.ExpectedAuthorityVersion || a.User.Status != identity.StatusActive {
		return out, identity.ForbiddenError{}
	}
	fields, err := kernel.CredentialCompromiseFields(phase.intent)
	if err != nil {
		return out, err
	}
	policyField, err := kernel.PasswordCompromiseCascadePolicyField(s.c.Cascade)
	if err != nil {
		return out, err
	}
	fields = append(fields, identity.FeatureField{Name: "admin.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.Reason}}, policyField)
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	if err != nil {
		return out, err
	}
	phase.expected = command
	plan, err := phase.plan(coordinator, registry, command, b)
	if err != nil {
		return out, err
	}
	out.CommandID = r.CommandID
	reservation, receipt, err := coordinator.ReserveCommand(ctx, b, command, plan)
	out.Outcome = receipt.Outcome
	if err != nil {
		return out, fmt.Errorf("password compromise reservation: %w", err)
	}
	if reservation == (kernel.Reservation{}) {
		// A concurrent submission of the same command reserved it first.
		return PasswordCompromiseResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeConflict}, identity.ConflictError{CommandID: r.CommandID}
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		out.Outcome = identity.CommitOutcomeUnknown
		return out, fmt.Errorf("password compromise begin: %w", err)
	}
	//glippy:ignore discarded-error -- safety net for early returns; after Commit it only reports closed Work.
	defer coordinator.Abort(w, identity.UnavailableError{})
	receipt, err = coordinator.ApplyFeature(ctx, w, command)
	if err == nil {
		receipt, err = coordinator.Commit(w, receipt)
	} else {
		receipt, err = coordinator.Abort(w, err)
	}
	out.Outcome = receipt.Outcome
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		return out, err
	}
	if receipt.Cascade == nil {
		// A committed compromise always admits its cascade; one without it is
		// not a usable success.
		return out, identity.UnavailableError{}
	}
	out.CascadeID = receipt.Cascade.CascadeID
	out.CredentialVersion, out.AuthorityVersion, err = s.committedVersions(ctx, keyedFirstPasswordQuery(b))
	return out, err
}

// committedVersions reads the committed successor versions from the kernel's
// retained compromise evidence for the command.
func (s *PasswordCompromiseService) committedVersions(ctx context.Context, q identity.RecoveryQuery) (uint64, uint64, error) {
	var version, authority string
	if err := s.pool.Raw().QueryRow(ctx, `SELECT after_credential_version::text,after_authority_version::text FROM identity.credential_compromises WHERE command_id=$1 AND tenant_id=$2 AND user_id=$3 AND credential_id=$4 AND operation=$5`, string(q.CommandID), string(q.TenantID), string(q.UserID), q.RecordID, q.OperationID).Scan(&version, &authority); err != nil {
		return 0, 0, readerFailure(ctx)
	}
	credential, err := canonicalVersion(version)
	if err != nil {
		return 0, 0, password.ErrPasswordWork
	}
	epoch, err := canonicalVersion(authority)
	if err != nil {
		return 0, 0, password.ErrPasswordWork
	}
	return credential, epoch, nil
}

// Recover reports a compromise command's original outcome under the current
// query policy, with its committed successor versions. It never re-executes.
func (s *PasswordCompromiseService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out PasswordCompromiseResult, err error) {
	actor, kind, ok := compromiseActor(caller)
	if ctx == nil || s == nil || s.repository == nil || !ok || q.OperationID != PasswordCompromiseOperation().OperationID || q.ActorKind != kind || q.ActorID != actor || q.TenantID != identity.TenantID(caller.Request.Tenant) {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.c.Repository.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			out.CredentialVersion, out.AuthorityVersion = 0, 0
		}
	}()
	coordinator, _, err := s.coordinator(&passwordCompromisePhase{service: s})
	if err != nil {
		return out, err
	}
	caller = caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.c.Coordinator.QueryPolicy.PolicyVersion)
	caller.Request.Action = authorization.Action(q.OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(q.UserID)}
	receipt, err := coordinator.RecoverFeatureCommand(ctx, q, caller)
	out.CommandID, out.Outcome = q.CommandID, receipt.Outcome
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		return out, err
	}
	if receipt.Cascade == nil {
		return out, identity.UnavailableError{}
	}
	out.CascadeID = receipt.Cascade.CascadeID
	out.CredentialVersion, out.AuthorityVersion, err = s.committedVersions(ctx, q)
	return out, err
}

func (PasswordCompromiseConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordpostgres.PasswordCompromiseConfig(redacted)"))
}
func (*PasswordCompromiseService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordpostgres.PasswordCompromiseService(redacted)"))
}
func (PasswordCompromiseRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordpostgres.PasswordCompromiseRequest(redacted)"))
}

// passwordCompromisePhase is the native participant: the kernel disables the
// reference and advances the user and credential epochs; this phase advances
// the password material's version with it, so reference and material stay
// equal and the reset journey can read and replace the password.
type passwordCompromisePhase struct {
	service  *PasswordCompromiseService
	expected identity.Command
	intent   kernel.CredentialCompromiseIntent
}

var _ kernel.PasswordCompromiseCascadeContributor = (*passwordCompromisePhase)(nil)
var _ kernel.FeatureCommitContributor = (*passwordCompromisePhase)(nil)

func (*passwordCompromisePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
}

// PasswordCompromiseCascadePolicy selects the cascade policy every
// compromise command binds.
func (p *passwordCompromisePhase) PasswordCompromiseCascadePolicy() kernel.PasswordCompromiseCascadePolicy {
	if p == nil || p.service == nil {
		return kernel.PasswordCompromiseCascadePolicy{}
	}
	return p.service.c.Cascade
}

func (*passwordCompromisePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{PasswordCompromiseOperation()}
}

func (p *passwordCompromisePhase) CredentialCompromise(c identity.Command) (kernel.CredentialCompromiseIntent, error) {
	if p == nil || p.service == nil || c == (identity.Command{}) || c != p.expected {
		return kernel.CredentialCompromiseIntent{}, password.ErrPasswordWork
	}
	return p.intent, nil
}

func (p *passwordCompromisePhase) plan(c *kernel.Coordinator, registry *kernel.ContributorRegistry, command identity.Command, b identity.CommandBinding) (kernel.CommandPlan, error) {
	version := p.intent.Credential.Version
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	actor := audit.ActorHuman
	if b.ActorKind == authorization.SubjectServiceAccount {
		actor = audit.ActorService
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: passwordCompromiseAudit, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: actor, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "credential", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "credential", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(version, 10), "aggregate.after_version": strconv.FormatUint(version+1, 10), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	op := PasswordCompromiseOperation()
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "credential", seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return c.PrepareCommandPlan(b, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "credential", Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, Lifecycle: &kernel.LifecyclePlan{EventType: passwordCompromiseEvent, BeforeVersion: version, AfterVersion: version + 1}, Audits: []kernel.AuditPlan{{EventType: passwordCompromiseAudit, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
}

func (p *passwordCompromisePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if _, err := p.CredentialCompromise(c); err != nil {
		return err
	}
	version := p.intent.Credential.Version
	if plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: PasswordCompromiseOperation()}) || plan.SubjectType != "credential" || plan.Capability != nil || plan.OTP != nil || plan.CommandCounters != nil ||
		plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: passwordCompromiseEvent, BeforeVersion: version, AfterVersion: version + 1}) || len(plan.Audits) != 1 {
		return password.ErrPasswordWork
	}
	a := plan.Audits[0]
	if a.EventType != passwordCompromiseAudit || !a.Required || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" {
		return password.ErrPasswordWork
	}
	return nil
}

// ApplyFeature advances the password material with its reference. The hash
// is kept: the disabled reference already refuses sign-in, and the reset
// journey replaces it.
func (p *passwordCompromisePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if _, err := p.CredentialCompromise(c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	cr := p.intent.Credential
	n, err := w.Exec(ctx, `UPDATE identity_password.credentials SET version=version+1,updated_at=GREATEST(updated_at,clock_timestamp()) WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3 AND version=$4::numeric AND encoded_hash IS NOT NULL`, string(cr.TenantID), string(cr.UserID), string(cr.ID), strconv.FormatUint(cr.Version, 10))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: PasswordCompromiseOperation(), BeforeVersion: cr.Version, AfterVersion: cr.Version + 1}, nil
}

func (p *passwordCompromisePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if _, err := p.CredentialCompromise(c); err != nil {
		return err
	}
	return w.RequireFeatureExecutionCommand(ctx, p, c)
}

// RecoverParticipant reads the kernel's retained compromise evidence for the
// command: the material advance commits atomically with it, and its absence
// is negative evidence.
func (p *passwordCompromisePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil || p.service == nil {
		return kernel.RecoveryUnknown, password.ErrPasswordWork
	}
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || feature.Operation != PasswordCompromiseOperation() {
		return kernel.RecoveryUnknown, password.ErrPasswordWork
	}
	rows, err := w.Query(ctx, `SELECT 1 FROM identity.credential_compromises WHERE command_id=$1 AND tenant_id=$2 AND user_id=$3 AND credential_id=$4 AND operation=$5`, string(b.CommandID), string(b.TenantID), string(b.UserID), b.RecordID, b.OperationID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	found := rows.Next()
	if rows.Err() != nil {
		return kernel.RecoveryUnknown, rows.Err()
	}
	if found {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

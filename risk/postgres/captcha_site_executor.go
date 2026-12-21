package postgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

// CaptchaSiteDisableExecutorConfig selects the exact trusted configuration
// publisher, provisioned site and existing primary command/effect owners.
// Caller must come from authenticated composition, never transport input.
// Admission and recovery authorization are separately selected and current.
type CaptchaSiteDisableExecutorConfig struct {
	Pool                   *database.Pool
	Authority              *CaptchaSiteAuthority
	Audit                  kernel.AuditContributor
	Lifecycle              kernel.LifecycleContributor
	Coordinator            kernel.CoordinatorConfig
	Caller                 authorization.DecisionContext
	RetentionPolicyVersion uint64
}

// CaptchaSiteDisableExecutor composes the existing Coordinator, not another
// workflow. Preparation allocates one retained original command; Execute and
// Recover never allocate event IDs, touch a provider or re-enable a site.
type CaptchaSiteDisableExecutor struct {
	pool        *database.Pool
	site        *CaptchaSiteAuthority
	owner       captchaSiteCommandAuthority
	coordinator *kernel.Coordinator
	registry    *kernel.ContributorRegistry
	actor       *authority.AuthorityStore
	caller      authorization.DecisionContext
	retention   uint64
	timeout     time.Duration
}

// NewCaptchaSiteDisableExecutor performs no IO. Canonical support of the same
// outbox owner is mandatory; a legacy-only contributor cannot silently downgrade.
func NewCaptchaSiteDisableExecutor(c CaptchaSiteDisableExecutorConfig) (*CaptchaSiteDisableExecutor, error) {
	return newCaptchaSiteCommandExecutor(c, c.Authority)
}

func newCaptchaSiteCommandExecutor(c CaptchaSiteDisableExecutorConfig, owner captchaSiteCommandAuthority) (*CaptchaSiteDisableExecutor, error) {
	if c.Pool == nil || c.Pool.Raw() == nil || c.Authority == nil || c.Authority.schema == "" || c.RetentionPolicyVersion == 0 || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil {
		return nil, risk.ErrInvalidPolicy
	}
	a := c.Authority.config
	r := c.Caller.Request
	op := owner.siteRegistration().Operation
	if r.Subject.Kind != authorization.SubjectServiceAccount || r.Tenant != authorization.TenantID(a.TenantID) || r.Action != authorization.Action(op.OperationID) || r.Resource.Type != kernel.CaptchaSiteResource || r.Resource.ID != authorization.ResourceID(a.SiteID) || uint64(c.Caller.PolicyRevision) != a.PolicyVersion || c.Coordinator.QueryPolicy.PolicyVersion != a.PolicyVersion || c.Coordinator.AdmissionPolicy.PolicyVersion != a.PolicyVersion {
		return nil, risk.ErrInvalidPolicy
	}
	if _, err := identity.ParseSubjectID(string(r.Subject.ID)); err != nil {
		return nil, risk.ErrInvalidPolicy
	}
	if !siteCommandLifecycleSupported(owner.siteRegistration(), c.Lifecycle) {
		return nil, risk.ErrInvalidPolicy
	}
	if _, ok := c.Audit.(kernel.RecoveryContributor); !ok {
		return nil, risk.ErrInvalidPolicy
	}
	if _, ok := c.Lifecycle.(kernel.RecoveryContributor); !ok {
		return nil, risk.ErrInvalidPolicy
	}
	domain, err := kernel.NewRepository(c.Pool, kernel.Config{MaximumDuration: c.Coordinator.MaximumDuration})
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, owner, c.Audit, c.Lifecycle})
	if err != nil {
		return nil, err
	}
	coord, err := kernel.NewCoordinator(c.Pool, registry, c.Coordinator)
	if err != nil {
		return nil, err
	}
	actor, err := authority.NewAuthorityStore(c.Pool.Raw(), a.MaximumDuration)
	if err != nil {
		return nil, err
	}
	return &CaptchaSiteDisableExecutor{pool: c.Pool, site: c.Authority, owner: owner, coordinator: coord, registry: registry, actor: actor, caller: c.Caller.Clone(), retention: c.RetentionPolicyVersion, timeout: c.Coordinator.MaximumDuration}, nil
}

func (e *CaptchaSiteDisableExecutor) binding(id identity.CommandID) identity.CommandBinding {
	op := e.owner.siteRegistration().Operation
	a := e.site.config
	r := e.caller.Request
	return identity.CommandBinding{CommandID: id, TenantID: a.TenantID, ActorID: identity.ActorID(r.Subject.ID), ActorKind: r.Subject.Kind, RecordID: string(a.SiteID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: a.PolicyID, PolicyVersion: a.PolicyVersion, CorrelationID: string(id)}
}
func siteRecoveryQuery(b identity.CommandBinding) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind, RecordID: b.RecordID, OperationID: b.OperationID}
}

// Prepare checks current authorization and the existing primary service epoch,
// then allocates one original immutable event identity. Retain the returned
// command. Existing command history requires Recover, not preparation renewal.
func (e *CaptchaSiteDisableExecutor) Prepare(ctx context.Context, id identity.CommandID) (identity.Command, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	b := e.binding(id)
	admission, err := e.coordinator.ObserveCommandAdmission(ctx, siteRecoveryQuery(b), e.caller)
	if err != nil {
		return identity.Command{}, err
	}
	if !admission.Absent {
		return identity.Command{}, identity.ConflictError{}
	}
	a := e.site.config
	actor, err := e.actor.Get(ctx, authority.AuthorityScope{TenantID: authorization.TenantID(a.TenantID), PolicyNamespace: a.AuthorityNamespace, SubjectID: e.caller.Request.Subject.ID})
	if err != nil {
		return identity.Command{}, err
	}
	return e.owner.prepareSiteCommand(b, actor.Version)
}

// Execute submits exactly the retained prepared command. Every call compares
// its original fingerprint through ReserveCommand, including terminal retries.
// A changed event/actor/epoch cannot be treated as an original successful retry.
func (e *CaptchaSiteDisableExecutor) Execute(ctx context.Context, c identity.Command) (identity.CommandResult, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	s, _, _, err := e.owner.decode(c)
	if err != nil || s.Binding != e.binding(s.Binding.CommandID) {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	admission, admissionErr := e.coordinator.ObserveCommandAdmission(ctx, siteRecoveryQuery(s.Binding), e.caller)
	if admissionErr != nil && (admission.Validate() != nil || admission.Absent || admission.Record.Outcome != identity.CommitOutcomeNotCommitted) {
		return identity.CommandResult{}, admissionErr
	}
	// An authorized terminal negative retains its classified historical error.
	// It must still pass the complete command fingerprint fence before replay;
	// a failed current read/policy check supplies no valid historical record.
	p, err := e.plan(c)
	if err != nil {
		return identity.CommandResult{}, err
	}
	res, result, err := e.coordinator.ReserveCommand(ctx, s.Binding, c, p)
	if err != nil || result.Outcome == identity.CommitOutcomeUnknown {
		return result, err
	}
	if result.Outcome == identity.CommitOutcomeCommitted {
		return e.Recover(ctx, s.Binding.CommandID)
	}
	if res == (kernel.Reservation{}) {
		// Busy and terminal negative replay are original observations, not
		// ownership of a new Work. Preserve their receipt and retry interval.
		return result, admissionErr
	}
	w, err := e.coordinator.Begin(ctx, res)
	if err != nil {
		return identity.CommandResult{}, err
	}
	//glippy:ignore discarded-error -- safety net for panics; after Commit or the explicit Abort it only reports closed Work.
	defer e.coordinator.Abort(w, identity.UnavailableError{})
	result, err = e.coordinator.ApplyFeature(ctx, w, c)
	if err != nil {
		return e.coordinator.Abort(w, err)
	}
	return e.coordinator.Commit(w, result)
}

// Recover returns only the original command's currently authorized durable
// outcome. It performs no preparation, mutation or new event allocation.
func (e *CaptchaSiteDisableExecutor) Recover(ctx context.Context, id identity.CommandID) (identity.CommandResult, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return identity.CommandResult{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	return e.coordinator.RecoverFeatureCommand(ctx, siteRecoveryQuery(e.binding(id)), e.caller)
}

func (e *CaptchaSiteDisableExecutor) plan(c identity.Command) (kernel.CommandPlan, error) {
	s, event, _, err := e.owner.decode(c)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	b := s.Binding
	before, after, successor := uint64(1), uint64(2), false
	if change, ok := e.owner.(*CaptchaSiteConfigurationChange); ok {
		before = change.configurationRevision()
		after, successor = before+1, change.successor
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	// This pure seed contains no occurrence claim. Work replaces occurrence and
	// ID with its existing primary-time audit. BindingDigest excludes those fields.
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Unix(0, 0).UTC(), Action: b.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "captcha_site", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "captcha_site", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(before, 10), "aggregate.after_version": strconv.FormatUint(after, 10), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, s.Operation, "captcha_site", seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	reg := e.owner.siteRegistration()
	return e.coordinator.PrepareCommandPlan(b, c, kernel.CommandPlan{CaptchaConfigurationSuccessor: successor, Contributors: e.registry.Descriptors(), SubjectType: "captcha_site", Feature: &reg, Lifecycle: &kernel.LifecyclePlan{EventType: siteCommandEvent(reg), BeforeVersion: before, AfterVersion: after, CanonicalEventID: event}, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: e.retention, RetentionClass: "protected", BindingDigest: digest}}})
}

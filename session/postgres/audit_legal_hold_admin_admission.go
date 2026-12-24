package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type auditLegalHoldAdmission struct {
	owner    *AuditLegalHoldAdministrator
	observed session.GetResult
	actor    session.SessionSpec
	csrf     session.CSRFToken
	caller   authorization.DecisionContext
	cmd      auditLegalHoldCommand
	binding  identity.CommandBinding
	command  identity.Command
}

// auditLegalHoldIntent binds a keyed create or update to its complete input
// and the original actor session, so a reused key with other input conflicts.
func auditLegalHoldIntent(actor session.SessionSpec, cmd auditLegalHoldCommand, policyID string, policyVersion uint64) (identity.RequestIntent, error) {
	operation := cmd.registration.Operation
	uintField := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	list := func(items []string) string {
		sorted := slices.Clone(items)
		slices.Sort(sorted)
		encoded, _ := json.Marshal(sorted)
		return string(encoded)
	}
	c := cmd.change
	fields := []identity.FeatureField{
		transferTextField("hold.target", cmd.holdID),
		transferTextField("hold.actor-session", actor.SessionID),
		uintField("hold.actor-session-version", actor.Version),
		transferTextField("hold.schema", operation.SchemaID),
		uintField("hold.schema-version", uint64(operation.SchemaVersion)),
		transferTextField("hold.authorization", policyID),
		uintField("hold.authorization-version", policyVersion),
		uintField("hold.expected-version", c.ExpectedVersion),
		transferTextField("hold.authority", c.Authority),
		transferTextField("hold.reason", c.Reason),
		transferTextField("hold.record-ids", list(c.Scope.RecordIDs)),
		transferTextField("hold.actions", list(c.Scope.Actions)),
	}
	for _, at := range []struct {
		name  string
		value time.Time
	}{{"hold.recorded-from", c.Scope.RecordedFrom}, {"hold.recorded-before", c.Scope.RecordedBefore}, {"hold.expires-at", c.ExpiresAt}} {
		if !at.value.IsZero() {
			fields = append(fields, identity.FeatureField{Name: at.name, Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: at.value.UTC()}})
		}
	}
	return identity.NewRequestIntent(fields)
}

func (p *auditLegalHoldAdmission) eligible(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg := p.owner.config
	if err := (&IssueExecutor{authorize: cfg.RequestKeys.Policy.Authorization, clock: cfg.RequestKeys.Policy.Clock}).allow(ctx, p.caller); err != nil {
		return err
	}
	return requireFreshArchiveHoldActor(p.observed, cfg.Source.Validation.Clock.Now())
}

// commandID maps a keyed create or update through the request-key store, or
// derives the release command ID from the tenant, hold and version.
func (p *auditLegalHoldAdmission) commandID(ctx context.Context, coord *kernel.Coordinator) (identity.CommandID, error) {
	operation := p.cmd.registration.Operation
	if p.cmd.release != nil {
		return p.owner.releaseCommandID(p.actor.TenantID, p.cmd.holdID, p.cmd.release.ExpectedVersion, p.actor.UserID, p.actor.SessionID)
	}
	cfg := p.owner.config
	intent, err := auditLegalHoldIntent(p.actor, p.cmd, cfg.PolicyID, cfg.RequestKeys.Policy.PolicyVersion)
	if err != nil {
		return "", err
	}
	keyCaller := p.caller.Clone()
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(operation.OperationID)}
	scope := kernel.RequestKeyScope{TenantID: p.actor.TenantID, ActorID: identity.ActorID(p.actor.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: operation.OperationID}
	key, err := coord.ResolveRequestKey(ctx, scope, p.cmd.key, intent, keyCaller)
	if err != nil {
		return "", err
	}
	return key.CommandID, nil
}

func (p *auditLegalHoldAdmission) execute(ctx context.Context, coord *kernel.Coordinator, registry *kernel.ContributorRegistry, phase *auditpg.LegalHoldContributor) (identity.CommandResult, error) {
	var zero identity.CommandResult
	cfg := p.owner.config
	operation := p.cmd.registration.Operation
	id, err := p.commandID(ctx, coord)
	if err != nil {
		return zero, err
	}
	p.binding = identity.CommandBinding{CommandID: id, TenantID: p.actor.TenantID, UserID: p.actor.UserID, ActorID: identity.ActorID(p.actor.UserID),
		ActorKind: authorization.SubjectUser, OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		PolicyID: cfg.PolicyID, PolicyVersion: cfg.RequestKeys.Policy.PolicyVersion, CorrelationID: string(id), RecordID: p.cmd.holdID}
	p.caller.CorrelationID = p.binding.CorrelationID
	q := identity.RecoveryQuery{CommandID: id, TenantID: p.binding.TenantID, UserID: p.binding.UserID, ActorID: p.binding.ActorID,
		ActorKind: p.binding.ActorKind, OperationID: p.binding.OperationID, RecordID: p.binding.RecordID}
	queryCaller := p.caller.Clone()
	queryCaller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(p.binding.UserID)}
	if err := p.eligible(ctx); err != nil {
		return zero, err
	}
	history, err := coord.ObserveCommandAdmission(ctx, q, queryCaller)
	if history.Validate() == nil && !history.Absent {
		return p.recover(ctx, coord, q, queryCaller)
	}
	if err != nil {
		return zero, err
	}
	if !history.Absent || history.Validate() != nil {
		return zero, identity.UnavailableError{}
	}
	active, err := p.owner.store.Load(ctx)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	var command identity.Command
	var plan kernel.CommandPlan
	switch {
	case p.cmd.release != nil:
		command, plan, err = phase.PrepareRelease(ctx, p.binding, *p.cmd.release, active.Version, registry.Descriptors())
	case p.cmd.change.ExpectedVersion == 0:
		command, plan, err = phase.PrepareCreate(ctx, p.binding, p.cmd.change, active.Version, registry.Descriptors())
	default:
		command, plan, err = phase.PrepareUpdate(ctx, p.binding, p.cmd.change, active.Version, registry.Descriptors())
	}
	if err != nil {
		return zero, err
	}
	p.command = command
	plan, err = coord.PrepareCommandPlan(p.binding, command, plan)
	if err != nil {
		return zero, err
	}
	reservation, result, err := coord.ReserveCommand(ctx, p.binding, command, plan)
	if err != nil {
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			// An exact contender may have reserved the command after our
			// absence read; its retained journal is the original receipt.
			if retained, _ := coord.ObserveCommandAdmission(ctx, q, queryCaller); retained.Validate() == nil && !retained.Absent {
				return p.recover(ctx, coord, q, queryCaller)
			}
		}
		return zero, err
	}
	if reservation != (kernel.Reservation{}) {
		result, err = p.commit(ctx, coord, reservation)
		if err != nil {
			return zero, err
		}
	}
	return p.confirm(ctx, result)
}

func (p *auditLegalHoldAdmission) requireCurrent(ctx context.Context, w kernel.Work, phase *auditpg.LegalHoldContributor, command identity.Command) error {
	binding, registration, _, err := w.FeatureScope(phase)
	if err != nil || command != p.command || binding != p.binding || registration != p.cmd.registration ||
		binding.UserID != p.actor.UserID || identity.UserID(binding.ActorID) != p.actor.UserID {
		return identity.ForbiddenError{}
	}
	cfg, original := p.owner.config, p.observed.Session
	directory, credential, policy, err := OriginalMFAPasswordSessionAdmission(cfg.Source.Profile, original, binding)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, phase, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, phase, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, phase, policy); err != nil {
		return err
	}
	factor, err := original.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		return identity.ForbiddenError{}
	}
	if err := mfapg.RequireAuditLegalHoldActorTOTPSessionFactor(ctx, w, phase, command, p.actor.UserID, factor.FactorID,
		mfapg.TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion}); err != nil {
		return err
	}
	if err := RequireCSRF(ctx, w, cfg.Source.Repository, original, p.csrf, cfg.CSRF); err != nil {
		return err
	}
	if err := p.eligible(ctx); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return requireFreshArchiveHoldActor(p.observed, now)
}

func (p *auditLegalHoldAdmission) recover(ctx context.Context, coord *kernel.Coordinator, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if err := p.eligible(ctx); err != nil {
		return identity.CommandResult{}, err
	}
	result, err := coord.RecoverFeatureCommand(ctx, q, caller)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return p.confirm(ctx, result)
}

func (p *auditLegalHoldAdmission) confirm(ctx context.Context, receipt identity.CommandResult) (identity.CommandResult, error) {
	var zero identity.CommandResult
	before := p.cmd.expectedVersion()
	switch receipt.Outcome {
	case identity.CommitOutcomeInProgress:
		return zero, identity.InProgressError{CommandID: p.binding.CommandID, RetryAfter: receipt.RetryAfter}
	case identity.CommitOutcomeNotCommitted:
		return zero, identity.NotCommittedError{CommandID: p.binding.CommandID}
	case identity.CommitOutcomeCommitted:
		if receipt.Validate() != nil || receipt.Binding != p.binding || receipt.Feature == nil || receipt.Feature.Operation != p.cmd.registration.Operation ||
			receipt.Feature.BeforeVersion != before || receipt.Feature.AfterVersion != before+1 || receipt.AuditEventID == "" {
			return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
	case identity.CommitOutcomeInvalid, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict:
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	default:
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if err := p.eligible(ctx); err != nil {
		return zero, err
	}
	return receipt, nil
}

func (p *auditLegalHoldAdmission) commit(ctx context.Context, coord *kernel.Coordinator, reservation kernel.Reservation) (identity.CommandResult, error) {
	var zero identity.CommandResult
	w, err := coord.Begin(ctx, reservation)
	if err != nil {
		return zero, err
	}
	// A Work already committed or aborted below makes this a no-op; it only
	// releases the reservation on an unexpected early return.
	defer func() { _, _ = coord.Abort(w, identity.UnavailableError{}) }()
	provisional, err := coord.ApplyFeature(ctx, w, p.command)
	if err != nil {
		result, abortErr := coord.Abort(w, err)
		if result.Outcome == identity.CommitOutcomeUnknown {
			return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		if abortErr != nil {
			return zero, abortErr
		}
		return zero, err
	}
	result, err := coord.Commit(w, provisional)
	if result.Outcome == identity.CommitOutcomeUnknown {
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return result, err
}

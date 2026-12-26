package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

// UserAnonymizePasswordAdmission is original, authenticated custody from the
// configured password owner. Its deadline and digest must describe the same
// original proof that it consumes in the supplied, coordinator-owned Work.
type UserAnonymizePasswordAdmission interface {
	CustodyDigest() ([32]byte, error)
	Deadline() (time.Time, error)
	ConsumeUserAnonymizePassword(context.Context, UserAnonymizePasswordWork) error
}

// UserAnonymizeServiceConfig selects the exact trusted Golib password, factor
// and passkey adapters at construction, not through an operation request.
// Authentication is the password owner's input type. Adapters must use the
// same primary and observe Work's serial, synchronous lifetime. They cannot
// start their own mutations, substitute authentication policy, or retain Work.
type UserAnonymizeServiceConfig[Authentication any] struct {
	RetentionPolicyVersion uint64
	MaximumCascadeDuration time.Duration
	ConsumerContracts      map[string]StatusConsumerContract
	PreparePassword        func(context.Context, identity.Command, Authentication) (UserAnonymizePasswordAdmission, error)
	AdvanceFactor          func(context.Context, UserAnonymizeAuthorityWork) error
	AdvancePasskey         func(context.Context, UserAnonymizeAuthorityWork) error
}

// UserAnonymizeService owns admission, original receipt recovery and pending
// status. It holds no open transactions and does not erase, acknowledge or
// close cleanup.
// Construct and retain it within trusted backend composition; zero is invalid.
type UserAnonymizeService[Authentication any] struct {
	owner        *CreationUnitOfWork
	authority    *authority.AuthorityStore
	prepare      func(context.Context, identity.Command, Authentication) (UserAnonymizePasswordAdmission, error)
	factor       func(context.Context, UserAnonymizeAuthorityWork) error
	passkey      func(context.Context, UserAnonymizeAuthorityWork) error
	snapshot     string
	manifest     [32]byte
	cascadeLimit time.Duration
}

// NewUserAnonymizeService validates the explicitly selected native composition
// without calling adapters or opening a transaction. The matching anonymization
// and all selected participant migrations must already be applied at use time.
func NewUserAnonymizeService[Authentication any](c *Coordinator, r *Repository, config UserAnonymizeServiceConfig[Authentication]) (*UserAnonymizeService[Authentication], error) {
	owner, err := NewCreationUnitOfWork(c, r, CreationUnitOfWorkConfig{RetentionPolicyVersion: config.RetentionPolicyVersion})
	if err != nil {
		return nil, err
	}
	if r.pool != c.pool || c.admissionPolicy == nil || c.queryPolicy == nil || config.PreparePassword == nil || config.AdvanceFactor == nil || config.AdvancePasskey == nil ||
		config.MaximumCascadeDuration <= 0 || config.MaximumCascadeDuration > 87600*time.Hour || config.MaximumCascadeDuration%time.Microsecond != 0 {
		return nil, coordinatorError()
	}
	store, err := authority.NewAuthorityStore(c.pool.Raw(), c.maximumDuration)
	if err != nil {
		return nil, coordinatorError()
	}
	snapshot, err := freezeUserAnonymizeConsumers(config.ConsumerContracts)
	if err != nil {
		return nil, err
	}
	return &UserAnonymizeService[Authentication]{owner: owner, authority: store, prepare: config.PreparePassword,
		factor: config.AdvanceFactor, passkey: config.AdvancePasskey, snapshot: snapshot, manifest: sha256.Sum256([]byte(snapshot)),
		cascadeLimit: config.MaximumCascadeDuration}, nil
}

func (*UserAnonymizeService[Authentication]) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeService(redacted)"))
}

// Request consumes the exact original administrator proof and commits the
// target barrier, authority advances, pending manifest, audit, outbox, and
// receipt atomically. A committed result establishes denial and pending cleanup,
// not completed anonymization. To recover after the proof expires use Recover.
func (s *UserAnonymizeService[Authentication]) Request(ctx context.Context, command identity.Command, input Authentication) (result identity.CommandResult, err error) {
	if s == nil || s.owner == nil || ctx == nil {
		return result, coordinatorError()
	}
	spec, ok := command.UserAnonymize()
	if !ok || identity.ActorID(spec.Binding.UserID) == spec.Binding.ActorID || spec.ConsumerManifestSHA256 != s.manifest || spec.RetentionPolicyVersion != s.owner.retention {
		return result, identity.InvalidInputError{Field: "user_anonymize"}
	}
	c := s.owner.coordinator
	if spec.Binding.PolicyVersion != c.admissionPolicy.PolicyVersion {
		return result, identity.ForbiddenError{}
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	password, err := s.prepare(bounded, command, input)
	if err != nil {
		return result, err
	}
	if nilQueryDependency(password) {
		return result, invalidWork()
	}
	deadline, err := password.Deadline()
	if err != nil || deadline.IsZero() {
		return result, identity.ForbiddenError{}
	}
	request, cancelProof := context.WithDeadline(bounded, deadline)
	defer cancelProof()
	digest, err := password.CustodyDigest()
	if err != nil {
		return result, identity.ForbiddenError{}
	}
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(spec.Binding.TenantID), PolicyNamespace: identitySelfPolicy, SubjectID: authorization.SubjectID(spec.Binding.UserID)}
	// Consult the real owner before holding transaction locks or a pool slot.
	// The subsequent in-Work CAS denies any intervening version change.
	current, err := s.authority.Get(request, scope)
	// The authorization consumer erases the target's authority rows after
	// admission, so an absent authority still answers a same-key replay of
	// the committed admission from its journal. A new command is refused.
	denied := errors.Is(err, authority.ErrAuthorityDenied)
	if err != nil && !denied {
		return result, readFailure(request, err)
	}
	reservation, result, err := s.reserve(request, command, spec, digest)
	if reservation.state == nil || err != nil {
		// A replayed abort answers with its original attempt's class.
		if err == nil && result.Outcome == identity.CommitOutcomeNotCommitted {
			err = c.TerminalReplayError(request, spec.Binding)
		}
		return userAnonymizeOutcome(result, err)
	}
	w, err := c.Begin(request, reservation)
	if err != nil {
		return unknownUserAnonymize(spec.Binding)
	}
	defer func() {
		if !w.state.closed {
			result, err = userAnonymizeOutcome(c.Abort(w, identity.UnavailableError{}))
		}
	}()
	if denied {
		if err := stageUserAnonymizeAbortAudits(request, w, spec); err != nil {
			//glippy:ignore callee-drops-context -- Abort terminalizes in bounded detached cleanup by contract (domain.go); caller cancellation must not prevent the denial receipt and audit.
			return userAnonymizeOutcome(c.Abort(w, err))
		}
		//glippy:ignore callee-drops-context -- Abort terminalizes in bounded detached cleanup by contract (domain.go); caller cancellation must not prevent the denial receipt and audit.
		return userAnonymizeOutcome(c.Abort(w, identity.ForbiddenError{}))
	}
	return userAnonymizeOutcome(s.apply(request, w, spec, password, deadline, current.Version))
}

func (s *UserAnonymizeService[Authentication]) reserve(ctx context.Context, command identity.Command, spec identity.UserAnonymizeCommandSpec, digest [32]byte) (Reservation, identity.CommandResult, error) {
	c, binding := s.owner.coordinator, spec.Binding
	q, err := prepareUserAnonymizeClaim(command, digest, c.keys.retained[c.keys.current])
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	seed, err := userAnonymizeAudit(ctx, binding, spec.ExpectedUserVersion, spec.ExpectedUserVersion, time.Now().UTC().Truncate(time.Microsecond), "conflict")
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	auditDigest, err := AuditBindingDigest(binding, seed)
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	lifecycle := userAnonymizeLifecyclePlan(spec)
	plan := CommandPlan{Contributors: s.owner.contributors, Lifecycle: &lifecycle,
		Audits: []AuditPlan{{EventType: binding.OperationID, SchemaVersion: 1, BindingDigest: auditDigest,
			RetentionPolicyVersion: s.owner.retention, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}
	return c.reservePreparedCommand(ctx, binding, command, q, plan, nil, nil)
}

func (s *UserAnonymizeService[Authentication]) apply(ctx context.Context, w Work, spec identity.UserAnonymizeCommandSpec, password UserAnonymizePasswordAdmission, deadline time.Time, authorizationVersion uint64) (identity.CommandResult, error) {
	c, binding := s.owner.coordinator, spec.Binding
	if err := stageUserAnonymizeAbortAudits(ctx, w, spec); err != nil {
		return c.Abort(w, err)
	}
	w.state.anonymizeDeadline = deadline
	if err := consumeUserAnonymizePassword(ctx, w, password.ConsumeUserAnonymizePassword); err != nil {
		return c.Abort(w, err)
	}
	if err := advanceUserAnonymizeAuthorities(ctx, w, authorizationVersion, s.factor, s.passkey); err != nil {
		return c.Abort(w, err)
	}
	if err := requireUserAnonymizeFresh(ctx, w); err != nil {
		return c.Abort(w, err)
	}
	receipt, err := admitUserAnonymizePending(ctx, w, s.snapshot, s.cascadeLimit)
	if err != nil {
		return c.Abort(w, err)
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return c.Abort(w, err)
	}
	success, err := userAnonymizeAudit(ctx, binding, receipt.PreviousUserVersion, receipt.UserVersion, now, "committed")
	if err != nil {
		return c.Abort(w, err)
	}
	if err := w.StageAudit(0, success); err != nil {
		return c.Abort(w, err)
	}
	return c.Commit(w, identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: success.ID(), UserAnonymize: &receipt})
}

// stageUserAnonymizeAbortAudits stages the protected audit for each abort
// class, so a refused or failed attempt still records its required audit.
func stageUserAnonymizeAbortAudits(ctx context.Context, w Work, spec identity.UserAnonymizeCommandSpec) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	w.state.execution.abortAudits = make(map[string]audit.Record, 5)
	for _, class := range [...]string{"denied", "conflict", "cancelled", "deadline-exceeded", "dependency-failure"} {
		record, err := userAnonymizeAudit(ctx, spec.Binding, spec.ExpectedUserVersion, spec.ExpectedUserVersion, now, class)
		if err != nil {
			return err
		}
		w.state.execution.abortAudits[class] = record
	}
	return nil
}

// Recover discloses only the original pending receipt to the current
// authenticated administrator. The caller must come from the backend's current
// session authentication, never an HTTP body; the coordinator evaluates current
// policy for the exact original target before disclosure. No old proof or
// credential is used, no claim is reserved, and no new mutation is attempted.
func (s *UserAnonymizeService[Authentication]) Recover(ctx context.Context, binding identity.CommandBinding, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if s == nil || s.owner == nil || ctx == nil || !userAnonymizeScopeValid(binding) {
		return identity.CommandResult{}, coordinatorError()
	}
	var expired bool
	result, err := s.owner.coordinator.queryCommandReceiptChecked(ctx, creationRecoveryQuery(binding), caller, func(observed commandObservation) error {
		expired = observed.until != nil && !observed.until.After(observed.now)
		return nil
	})
	if result.Outcome != identity.CommitOutcomeInvalid && result.Binding != binding {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	if result.Outcome == identity.CommitOutcomeInProgress && expired {
		return unknownUserAnonymize(binding)
	}
	return userAnonymizeOutcome(result, err)
}

func userAnonymizeScopeValid(b identity.CommandBinding) bool {
	// This is structural validation only. The original intent and exact stored
	// binding still come from the journal, and current authorization is separate.
	return b.OperationID == identity.UserAnonymizeOperation && b.SchemaID == identity.UserAnonymizeSchema && b.SchemaVersion == 1 &&
		b.ActorKind == authorization.SubjectUser && b.ActorID != identity.ActorID(b.UserID) && b.AnonymousFlowID == "" && b.RecordID == "" && b.LinkMode == 0
}

func userAnonymizeAudit(ctx context.Context, b identity.CommandBinding, before, after uint64, now time.Time, class string) (audit.Record, error) {
	return securityMutationAudit(ctx, b, before, after, now, class, b.OperationID, "user", string(b.UserID), "protected", false)
}

func userAnonymizeOutcome(result identity.CommandResult, err error) (identity.CommandResult, error) {
	if result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: result.Binding.CommandID}
	}
	return result, err
}

func unknownUserAnonymize(binding identity.CommandBinding) (identity.CommandResult, error) {
	return userAnonymizeOutcome(identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeUnknown}, nil)
}

func requireUserAnonymizeFresh(ctx context.Context, w Work) error {
	if err := w.usable(); err != nil {
		return err
	}
	if !w.state.anonymizePasswordConsumed || !w.state.anonymizeAuthDone || w.state.anonymizeDeadline.IsZero() {
		return w.fail(ctx, invalidWork())
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(w.state.anonymizeDeadline) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}

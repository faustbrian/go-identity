package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// DirectoryUserImportServiceConfig enables one exact tenant, directory and
// service account. ValidateCanonicalUserID is trusted, concurrency-safe policy;
// it checks the exact spelling and must not allocate or normalize an ID.
type DirectoryUserImportServiceConfig struct {
	TenantID                identity.TenantID
	SourceID                identity.DirectorySourceID
	ActorID                 identity.ActorID
	GlobalAuthorityID       string
	ActorPolicyNamespace    string
	PolicyID                string
	RetentionPolicyVersion  uint64
	ValidateCanonicalUserID func(context.Context, identity.UserID) error
}

// DirectoryUserImportRequest is trusted native input, never a transport
// payload. The caller context comes from authenticated server composition;
// the authority versions are frozen primary observations, not credentials.
// Reuse the same input to retry the same command. A new local user requires
// ExpectedUserVersion zero; an existing mapping requires the exact local
// positive version. SourceVersion is an independent counter.
type DirectoryUserImportRequest struct {
	CommandID           identity.CommandID
	Snapshot            identity.DirectoryUserImportSnapshot
	Caller              authorization.DecisionContext
	GlobalVersion       uint64
	TenantVersion       uint64
	ActorVersion        uint64
	ExpectedUserVersion uint64
}

// DirectoryUserImportService uses the existing command and audit owners; it
// neither provisions source credentials nor exposes an external endpoint.
type DirectoryUserImportService struct {
	owner  *CreationUnitOfWork
	config DirectoryUserImportServiceConfig
}

// NewDirectoryUserImportService validates the exact composition without I/O.
func NewDirectoryUserImportService(c *Coordinator, r *Repository, config DirectoryUserImportServiceConfig) (*DirectoryUserImportService, error) {
	owner, err := NewCreationUnitOfWork(c, r, CreationUnitOfWorkConfig{RetentionPolicyVersion: config.RetentionPolicyVersion})
	if err != nil {
		return nil, err
	}
	if r.pool != c.pool || c.admissionPolicy == nil || c.queryPolicy == nil || config.ValidateCanonicalUserID == nil {
		return nil, coordinatorError()
	}
	for _, field := range []string{string(config.TenantID), string(config.SourceID), string(config.ActorID), config.GlobalAuthorityID, config.ActorPolicyNamespace, config.PolicyID} {
		if !queryScopeText(field) {
			return nil, coordinatorError()
		}
	}
	return &DirectoryUserImportService{owner: owner, config: config}, nil
}

// Import authorizes the exact actor, target and action, then mutates the owned
// rows, audit, initial lifecycle notification and receipt in the same Work.
// Any ambiguous outcome requires scope-authorized Recover or an exact retry.
func (s *DirectoryUserImportService) Import(ctx context.Context, req DirectoryUserImportRequest) (result identity.CommandResult, err error) {
	if s == nil || s.owner == nil || ctx == nil || req.Snapshot.Validate() != nil {
		return result, identity.InvalidInputError{Field: "directory_user_import"}
	}
	if req.Snapshot.TenantID != s.config.TenantID || req.Snapshot.SourceID != s.config.SourceID {
		return result, identity.ForbiddenError{}
	}
	c := s.owner.coordinator
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	binding := s.binding(req.CommandID, req.Snapshot.UserID, req.Caller.PolicyRevision)
	command, err := identity.NewDirectoryUserImportCommand(identity.DirectoryUserImportCommand{
		Binding: binding, Snapshot: req.Snapshot, ExpectedUserVersion: req.ExpectedUserVersion,
		Authority: identity.DirectoryUserImportAuthority{
			GlobalID: s.config.GlobalAuthorityID, ActorPolicyNamespace: s.config.ActorPolicyNamespace,
			GlobalVersion: req.GlobalVersion, TenantVersion: req.TenantVersion, ActorVersion: req.ActorVersion,
		},
	})
	if err != nil {
		return result, err
	}
	allowed, policyErr := authorizeCommandObservation(bounded, creationRecoveryQuery(binding), req.Caller, c.admissionPolicy, true)
	if policyErr != nil {
		return result, identity.UnavailableError{}
	}
	if !allowed {
		return result, identity.ForbiddenError{}
	}
	if err := s.config.ValidateCanonicalUserID(bounded, req.Snapshot.UserID); err != nil {
		return result, identity.InvalidInputError{Field: "user_id"}
	}
	reservation, result, err := s.reserve(bounded, command, binding, req.ExpectedUserVersion)
	if err != nil || reservation.state == nil {
		if err == nil && result.Outcome == identity.CommitOutcomeNotCommitted {
			err = identity.ConflictError{}
		}
		return result, err
	}
	work, err := c.Begin(bounded, reservation)
	if err != nil {
		return result, err
	}
	defer func() {
		if !work.state.closed {
			result, err = c.Abort(work, identity.UnavailableError{})
		}
	}()
	now, err := work.DatabaseTime(bounded)
	if err != nil {
		return c.Abort(work, err)
	}
	work.state.execution.abortAudits = make(map[string]audit.Record, 5)
	for _, class := range []string{"denied", "conflict", "cancelled", "deadline-exceeded", "dependency-failure"} {
		record, e := directoryImportAudit(bounded, binding, 0, 0, now, class)
		if e != nil {
			return c.Abort(work, e)
		}
		work.state.execution.abortAudits[class] = record
	}
	effect, err := s.owner.repository.applyDirectoryUserImport(bounded, work, command)
	if err != nil {
		if directoryImportConflict(err) {
			denial, classified := c.Abort(work, identity.ConflictError{})
			if denial.Outcome == identity.CommitOutcomeNotCommitted {
				return denial, err
			}
			return denial, classified
		}
		return c.Abort(work, err)
	}
	success, err := directoryImportAudit(bounded, binding, effect.expectedVersion, effect.user.Version, now, "committed")
	if err != nil {
		return c.Abort(work, err)
	}
	if err := work.StageAudit(0, success); err != nil {
		return c.Abort(work, err)
	}
	if effect.expectedVersion == 0 {
		if err := work.StageLifecycle(0, now); err != nil {
			return c.Abort(work, err)
		}
	}
	return c.Commit(work, identity.CommandResult{
		Binding: binding, Outcome: identity.CommitOutcomeCommitted, User: effect.user,
		ExpectedVersion: effect.expectedVersion, DirectoryUserImport: &effect.receipt, AuditEventID: success.ID(),
	})
}

// Recover reads the original receipt under current query authorization. It
// never reconstructs success from current user or mapping state.
func (s *DirectoryUserImportService) Recover(ctx context.Context, commandID identity.CommandID, user identity.UserID, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if s == nil || s.owner == nil || ctx == nil {
		return identity.CommandResult{}, coordinatorError()
	}
	return s.owner.coordinator.queryCommandReceipt(ctx, creationRecoveryQuery(s.binding(commandID, user, caller.PolicyRevision)), caller)
}

func (s *DirectoryUserImportService) binding(id identity.CommandID, user identity.UserID, revision authorization.Revision) identity.CommandBinding {
	return identity.CommandBinding{
		CommandID: id, TenantID: s.config.TenantID, UserID: user, ActorID: s.config.ActorID, ActorKind: authorization.SubjectServiceAccount,
		OperationID: identity.DirectoryUserImportOperation, SchemaID: identity.DirectoryUserImportSchema, SchemaVersion: 1,
		PolicyID: s.config.PolicyID, PolicyVersion: uint64(revision), CorrelationID: string(id), RecordID: string(s.config.SourceID),
	}
}

func (s *DirectoryUserImportService) reserve(ctx context.Context, command identity.Command, binding identity.CommandBinding, expected uint64) (Reservation, identity.CommandResult, error) {
	c := s.owner.coordinator
	key := c.keys.retained[c.keys.current]
	q, err := prepareClaim(command, key)
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	seed, err := directoryImportAudit(ctx, binding, 0, 0, time.Now().UTC().Truncate(time.Microsecond), "conflict")
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	digest, err := AuditBindingDigest(binding, seed)
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	p := CommandPlan{Audits: []AuditPlan{{EventType: identity.DirectoryUserImportOperation, SchemaVersion: 1,
		BindingDigest: digest, RetentionPolicyVersion: s.config.RetentionPolicyVersion, RequiredRecordCount: 1,
		MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}
	if expected == 0 {
		p.Lifecycle = &LifecyclePlan{EventType: kernelLifecycleEvent(binding.OperationID), AfterVersion: 1}
	}
	for _, entry := range s.owner.contributors {
		if entry.Owner != "outbox/postgres" || p.Lifecycle != nil {
			p.Contributors = append(p.Contributors, entry)
		}
	}
	fingerprint := claimFingerprint(key, q.canonical)
	p.Digest, err = KernelPlanDigest(binding, fingerprint, p)
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	return c.reservePreparedCommand(ctx, binding, command, q, p, nil, nil)
}

func directoryImportAudit(ctx context.Context, b identity.CommandBinding, before, after uint64, now time.Time, class string) (audit.Record, error) {
	return securityMutationAudit(ctx, b, before, after, now, class, identity.DirectoryUserImportOperation, "user", string(b.UserID), "standard", false)
}

func directoryImportConflict(err error) bool {
	return errors.Is(err, identity.ErrDirectoryUserImportConflict) ||
		errors.Is(err, identity.ErrDirectoryUserImportStale) ||
		errors.Is(err, identity.ErrDirectoryUserImportTerminal)
}

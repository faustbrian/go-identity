package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const (
	adminUserDeleteAction = identity.AdminUserDeleteOperation
	// adminUserDeleteResource is the policy resource type the action is
	// decided on, the same target type as a role set.
	adminUserDeleteResource = "identity.user"
	// adminUserDeleteRecord is the kernel plan, audit and lifecycle subject.
	adminUserDeleteRecord = "user"
)

func adminUserDeleteOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/admin", OperationID: adminUserDeleteAction, SchemaID: "identity.admin.user-delete.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func adminUserDeleteDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/admin/postgres", ContractID: adminUserDeleteAction, Version: 1}
}

// AdminUserDeleteCatalog is the deployment's authorization catalog as the
// admin user deletion owner uses it. It grants nothing. Implementations must
// be bounded, honor ctx and support concurrent calls.
//
// CurrentRevision returns the positive revision each deletion is decided at;
// it is called before the Work. LockAdministrators runs inside the Work after
// the session recheck and before any organization or user row is read. It
// must read only through w, must lock the catalog revision exclusively (FOR
// UPDATE) until the Work ends, so concurrent deletions and role sets
// serialize on it, and returns the administrator role ID whose last active
// holder may not be deleted. It returns authorization.ErrRevisionConflict
// when rev is no longer current and another error only for an outage or
// cancellation. *PlatformCatalog implements it.
type AdminUserDeleteCatalog interface {
	CurrentRevision(context.Context) (authorization.Revision, error)
	LockAdministrators(ctx context.Context, w Work, rev authorization.Revision) (authorization.RoleID, error)
}

// AdminUserDeleteOwnership is the narrow read-only port to the organization
// owner. SoleOrganizationOwner reports whether user is the only owner of any
// active organization in tenant. It runs inside the deletion's Work after the
// catalog lock and before the user rows are locked, must read only through w
// and must lock what it reads (for example FOR SHARE on the owner
// memberships) until the Work ends, so an owner change cannot commit between
// the check and the deletion. Two errors are definite refusals, journaled
// and replayed on the same key: ErrAdminDeleteOwnershipUnbounded, for a user
// owning more organizations than the port reads in one bound
// (AdminUserDeleteOwnershipUnbounded), and any other identity.ConflictError
// (AdminUserDeleteConflict). Any other error refuses the deletion as an
// outage. None ever skips the check.
// ErrAdminDeleteOwnershipUnbounded is an AdminUserDeleteOwnership port's
// refusal of a user owning more organizations than it reads in one bound.
var ErrAdminDeleteOwnershipUnbounded = errors.New("identity: organization ownership exceeds the sole-owner bound")

type AdminUserDeleteOwnership interface {
	SoleOrganizationOwner(ctx context.Context, w Work, tenant identity.TenantID, user identity.UserID) (bool, error)
}

// AdminUserDeleteServiceConfig selects the native admin user deletion owner.
// Coordinator must set QueryPolicy and AdmissionPolicy. Policy decides the
// action on the target at the catalog's current revision. Ownership is
// required: there is no composition without the sole-owner check. Reasons is
// the 1..32 registered reason codes a request may carry. ConsumerContracts is
// the complete identity_delete manifest, frozen at construction.
// RetentionPolicyVersion is the configured retention policy every request
// must name. KeyAuthority derives each original command identity from the
// request's idempotency key, tenant, actor and target.
type AdminUserDeleteServiceConfig struct {
	Coordinator            CoordinatorConfig
	Audit, Lifecycle       Contributor
	Policy                 authorization.Service
	Catalog                AdminUserDeleteCatalog
	Ownership              AdminUserDeleteOwnership
	PolicyID               string
	AuditRetentionVersion  uint64
	RetentionPolicyVersion uint64
	Reasons                []identity.PolicyReason
	ConsumerContracts      map[string]StatusConsumerContract
	KeyAuthority           [32]byte
	Clock                  clock.Clock
	// SecurityLog receives one structured warning per refusal made before
	// reservation, which writes no journal or audit record. Callers rate
	// limit the operation upstream (rate.admin).
	SecurityLog *slog.Logger
}

// Format redacts the key authority.
func (AdminUserDeleteServiceConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminUserDeleteServiceConfig(redacted)"))
}

// AdminUserDeleteService owns identity.admin.user-delete for one tenant. One
// original command suspends the target as deletion-pending, advances its
// user, authority, privacy, identifier and credential versions, clears its
// role assignment and admits the identity_delete cascade with every consumer
// pending, together with its audit and lifecycle event. It never reports
// consumer cleanup or terminal deletion.
type AdminUserDeleteService struct {
	pool     *database.Pool
	domain   *Repository
	config   AdminUserDeleteServiceConfig
	tenant   identity.TenantID
	snapshot string
}

// NewAdminUserDeleteService borrows the pool and kernel repository. Apply
// AdminUserDeleteMigrationSource first.
func NewAdminUserDeleteService(pool *database.Pool, domain *Repository, tenant identity.TenantID, c AdminUserDeleteServiceConfig) (*AdminUserDeleteService, error) {
	invalid := identity.InvalidInputError{Field: "admin_user_delete_service"}
	if pool == nil || pool.Raw() == nil || domain == nil || !adminDirectoryID(string(tenant)) || nilAdminDependency(c.Policy) || nilAdminDependency(c.Catalog) || nilAdminDependency(c.Ownership) || nilAdminDependency(c.Audit) || nilAdminDependency(c.Lifecycle) || nilAdminDependency(c.Clock) || c.SecurityLog == nil ||
		c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil || !validCommandQueryPolicy(*c.Coordinator.QueryPolicy) || !validCommandQueryPolicy(*c.Coordinator.AdmissionPolicy) ||
		c.PolicyID == "" || c.AuditRetentionVersion == 0 || c.RetentionPolicyVersion == 0 || c.KeyAuthority == ([32]byte{}) || !validAdminDeleteReasons(c.Reasons) {
		return nil, invalid
	}
	snapshot, err := freezeDeletionConsumers(c.ConsumerContracts)
	if err != nil {
		return nil, invalid
	}
	c.Reasons = slices.Clone(c.Reasons)
	c.ConsumerContracts = nil
	return &AdminUserDeleteService{pool: pool, domain: domain, config: c, tenant: tenant, snapshot: snapshot}, nil
}

func validAdminDeleteReasons(reasons []identity.PolicyReason) bool {
	if len(reasons) < 1 || len(reasons) > 32 {
		return false
	}
	// A reason is valid exactly when a request carrying it validates.
	key, err := identity.NewIdempotencyKey([]byte("reason-probe"))
	if err != nil {
		return false
	}
	for i, r := range reasons {
		probe := identity.AdminUserDeleteRequest{IdempotencyKey: key, Actor: "a", Target: "b", Reason: r, ExpectedUserVersion: 1, ExpectedAuthorityVersion: 1, ExpectedPrivacyEpoch: 1, ExpectedLegalHoldVersion: 1, RetentionPolicyVersion: 1}
		if probe.Validate() != nil || slices.Contains(reasons[:i], r) {
			return false
		}
	}
	return true
}

func adminDeleteError(kind identity.AdminUserDeleteErrorKind) error {
	return identity.AdminUserDeleteError{Kind: kind}
}

func adminDeleteUnknown(id identity.CommandID) error {
	return identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteUnknownCommit, CommandID: id}
}

func adminDeleteFailure(ctx context.Context, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return adminDeleteError(identity.AdminUserDeleteCancelled)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return adminDeleteError(identity.AdminUserDeleteDeadlineExceeded)
	case errors.As(err, new(identity.ConflictError)):
		return adminDeleteError(identity.AdminUserDeleteConflict)
	case errors.As(err, new(identity.ForbiddenError)):
		return adminDeleteError(identity.AdminUserDeleteForbidden)
	case errors.As(err, new(identity.InvalidInputError)):
		return adminDeleteError(identity.AdminUserDeleteInvalidInput)
	default:
		return adminDeleteError(identity.AdminUserDeleteUnavailable)
	}
}

// commandID derives the original command from the request key, so a retry
// with the same key reaches the same journal entry and intent fingerprint.
func (s *AdminUserDeleteService) commandID(r identity.AdminUserDeleteRequest) (identity.CommandID, error) {
	digest, err := r.IdempotencyKey.Digest(s.config.KeyAuthority)
	if err != nil {
		return "", identity.InvalidInputError{Field: "admin_user_delete_key"}
	}
	mac := hmac.New(sha256.New, s.config.KeyAuthority[:])
	_, _ = mac.Write([]byte("identity.admin.user-delete.command.v1\x00"))
	for _, part := range []string{string(s.tenant), string(r.Actor), string(r.Target)} {
		_, _ = mac.Write([]byte(strconv.Itoa(len(part))))
		_, _ = mac.Write([]byte{0})
		_, _ = mac.Write([]byte(part))
	}
	_, _ = mac.Write(digest[:])
	raw := mac.Sum(nil)[:16]
	raw[0] |= 1 // never the reserved all-zero command
	return identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
}

// adminDeleteTarget is the target's observed deletion fence.
type adminDeleteTarget struct {
	version, authority, privacy, holdVersion uint64
	hold                                     bool
	status, disposition                      string
	// expires is the suspension expiry, if any, recorded as the prior status.
	expires *time.Time
}

func (t adminDeleteTarget) admits(r identity.AdminUserDeleteRequest) bool {
	return t.version == r.ExpectedUserVersion && t.authority == r.ExpectedAuthorityVersion && t.privacy == r.ExpectedPrivacyEpoch && t.holdVersion == r.ExpectedLegalHoldVersion &&
		t.disposition == "idle" && (t.status == string(identity.StatusActive) || t.status == string(identity.StatusSuspended) || t.status == string(identity.StatusBanned))
}

const adminDeleteTargetSQL = `SELECT version::text,authority_version::text,privacy_epoch::text,legal_hold_version::text,legal_hold,status,privacy_disposition,status_expires_at
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`

func scanAdminDeleteTarget(row pgx.Row) (adminDeleteTarget, error) {
	var t adminDeleteTarget
	var version, authority, privacy, hold string
	if err := row.Scan(&version, &authority, &privacy, &hold, &t.hold, &t.status, &t.disposition, &t.expires); err != nil {
		return adminDeleteTarget{}, err
	}
	for _, field := range []struct {
		text   string
		target *uint64
	}{{version, &t.version}, {authority, &t.authority}, {privacy, &t.privacy}, {hold, &t.holdVersion}} {
		value, err := strconv.ParseUint(field.text, 10, 64)
		if err != nil || value == 0 {
			return adminDeleteTarget{}, identity.UnavailableError{}
		}
		*field.target = value
	}
	return t, nil
}

func (s *AdminUserDeleteService) decide(ctx context.Context, rev authorization.Revision, actor, target identity.UserID) (bool, error) {
	d, err := s.config.Policy.Decide(ctx, authorization.DecisionContext{PolicyRevision: rev, Request: authorization.Request{
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)}, Action: authorization.Action(adminUserDeleteAction), Tenant: authorization.TenantID(s.tenant),
		Resource:    authorization.Resource{Type: adminUserDeleteResource, ID: authorization.ResourceID(target)},
		Environment: authorization.Environment{Time: s.config.Clock.Now()},
	}})
	if err != nil || d.Revision != rev {
		return false, identity.UnavailableError{}
	}
	return d.Outcome == authorization.Allow, nil
}

// AdminUserDelete deletes another user. A policy denial or an inactive actor
// is AdminUserDeleteForbidden without writing; an administrator naming
// themselves is AdminUserDeleteSelfTarget, and must use the self-service
// deletion request instead.
func (s *AdminUserDeleteService) AdminUserDelete(ctx context.Context, r identity.AdminUserDeleteRequest) (identity.AdminUserDeleteResult, error) {
	return s.delete(ctx, r, nil)
}

// AdminUserDeleteWithAdmission is AdminUserDelete for a transport whose
// administrator session custody must hold inside the protected Work. admit
// runs first in the Work, reading only through w, and receives the exact
// request the Work executes. It follows the AdminUserRoleSetWithAdmission
// contract: identity.ForbiddenError is a journaled definite refusal
// (AdminUserDeleteUnauthenticated, replayed on the same key), cancellation
// keeps its class, and any other error is a journaled outage
// (AdminUserDeleteUnavailable). admit may take FOR SHARE locks on the
// administrator's own session rows and nothing else.
func (s *AdminUserDeleteService) AdminUserDeleteWithAdmission(ctx context.Context, r identity.AdminUserDeleteRequest, admit func(context.Context, Work, identity.AdminUserDeleteRequest) error) (identity.AdminUserDeleteResult, error) {
	if admit == nil {
		return identity.AdminUserDeleteResult{}, adminDeleteError(identity.AdminUserDeleteInvalidInput)
	}
	return s.delete(ctx, r, admit)
}

func (s *AdminUserDeleteService) delete(ctx context.Context, r identity.AdminUserDeleteRequest, admit func(context.Context, Work, identity.AdminUserDeleteRequest) error) (identity.AdminUserDeleteResult, error) {
	var zero identity.AdminUserDeleteResult
	if s == nil || ctx == nil || r.Validate() != nil || !adminDirectoryID(string(r.Actor)) || !adminDirectoryID(string(r.Target)) || !slices.Contains(s.config.Reasons, r.Reason) || r.RetentionPolicyVersion != s.config.RetentionPolicyVersion {
		return zero, adminDeleteError(identity.AdminUserDeleteInvalidInput)
	}
	if r.Actor == r.Target {
		return zero, adminDeleteError(identity.AdminUserDeleteSelfTarget)
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	rev, err := s.config.Catalog.CurrentRevision(bounded)
	if err != nil || rev == 0 {
		return zero, adminDeleteFailure(bounded, identity.UnavailableError{})
	}
	id, err := s.commandID(r)
	if err != nil {
		return zero, adminDeleteFailure(bounded, err)
	}
	// The actor's authority is read before the policy decision; the locked
	// read inside the Work must still see it.
	var actorVersion uint64
	var actorStatus, version string
	err = s.pool.Raw().QueryRow(bounded, `SELECT authority_version::text,status FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(s.tenant), string(r.Actor)).Scan(&version, &actorStatus)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		actorStatus, err = "", nil
	case err == nil:
		if actorVersion, err = strconv.ParseUint(version, 10, 64); err != nil || actorVersion == 0 {
			err = identity.UnavailableError{}
		}
	}
	if err != nil {
		return zero, adminDeleteFailure(bounded, err)
	}
	allowed, err := s.decide(bounded, rev, r.Actor, r.Target)
	if err != nil {
		return zero, adminDeleteFailure(bounded, err)
	}
	if !allowed || actorStatus != string(identity.StatusActive) {
		reason := "policy"
		if allowed {
			reason = "inactive_actor"
		}
		s.logDenial(bounded, id, r, rev, reason)
		return zero, adminDeleteError(identity.AdminUserDeleteForbidden)
	}
	p := &adminUserDeletePhase{service: s, input: r, revision: rev, admit: admit, actorVersion: actorVersion}
	p.binding = identity.CommandBinding{CommandID: id, TenantID: s.tenant, UserID: r.Target, ActorID: identity.ActorID(r.Actor), ActorKind: authzv3.SubjectUser, OperationID: adminUserDeleteAction, PolicyID: s.config.PolicyID, PolicyVersion: uint64(rev), SchemaID: adminUserDeleteOperation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: string(r.Target)}
	fields := []identity.FeatureField{
		{Name: "admin.user-delete.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.Reason)}},
		{Name: "admin.user-delete.expected-user-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.ExpectedUserVersion}},
		{Name: "admin.user-delete.expected-authority-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.ExpectedAuthorityVersion}},
		{Name: "admin.user-delete.expected-privacy-epoch", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.ExpectedPrivacyEpoch}},
		{Name: "admin.user-delete.expected-legal-hold-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.ExpectedLegalHoldVersion}},
		{Name: "admin.user-delete.retention-policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.RetentionPolicyVersion}},
		// The catalog revision is frozen into the intent: a retry of the same
		// key replays this command at this revision.
		{Name: "admin.user-delete.catalog-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(rev)}},
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: adminUserDeleteOperation(), Fields: fields})
	if err != nil {
		return zero, adminDeleteError(identity.AdminUserDeleteInvalidInput)
	}
	return s.execute(bounded, p)
}

func (s *AdminUserDeleteService) recoveryScope(p *adminUserDeletePhase, receipts *CommandQueryPolicy) (identity.RecoveryQuery, authzv3.DecisionContext) {
	b := p.binding
	caller := authzv3.DecisionContext{PolicyRevision: authzv3.Revision(receipts.PolicyVersion), CorrelationID: string(b.CommandID), Request: authzv3.Request{Subject: authzv3.Subject{Kind: authzv3.SubjectUser, ID: authzv3.SubjectID(p.input.Actor)}, Action: authzv3.Action(adminUserDeleteAction), Tenant: authzv3.TenantID(s.tenant), Resource: authzv3.Resource{Type: adminUserDeleteResource, ID: authzv3.ResourceID(p.input.Target)}}}
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}, caller
}

func (s *AdminUserDeleteService) execute(ctx context.Context, p *adminUserDeletePhase) (identity.AdminUserDeleteResult, error) {
	var zero identity.AdminUserDeleteResult
	registry, err := NewContributorRegistry([]Contributor{s.domain, p, s.config.Audit, s.config.Lifecycle})
	if err != nil {
		return zero, adminDeleteError(identity.AdminUserDeleteUnavailable)
	}
	coordinator, err := NewCoordinator(s.pool, registry, s.config.Coordinator)
	if err != nil {
		return zero, adminDeleteError(identity.AdminUserDeleteUnavailable)
	}
	query, caller := s.recoveryScope(p, s.config.Coordinator.AdmissionPolicy)
	admission, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return s.terminal(ctx, p, admission.Record, err)
	}
	if !admission.Absent {
		return s.recover(ctx, p, coordinator, admission.Record)
	}
	// The target's fence is checked against current state before reserving
	// and again under the row locks inside Work.
	target, err := scanAdminDeleteTarget(s.pool.Raw().QueryRow(ctx, adminDeleteTargetSQL, string(s.tenant), string(p.input.Target)))
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, adminDeleteError(identity.AdminUserDeleteConflict)
	}
	if err != nil {
		return zero, adminDeleteFailure(ctx, err)
	}
	if !target.admits(p.input) {
		return zero, adminDeleteError(identity.AdminUserDeleteConflict)
	}
	//glippy:ignore callee-drops-context -- This closed kernel mutation selects only the synchronous in-memory codec; reservation retains the bounded caller context.
	plan, err := p.plan(coordinator, registry)
	if err != nil {
		return zero, adminDeleteError(identity.AdminUserDeleteUnavailable)
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, p.binding, p.command, plan)
	if reservation == (Reservation{}) && (result.Outcome == identity.CommitOutcomeInProgress || result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError))) {
		observed, observeErr := coordinator.ObserveCommandAdmission(ctx, query, caller)
		if observeErr != nil {
			return s.terminal(ctx, p, observed.Record, observeErr)
		}
		if !observed.Absent {
			return s.recover(ctx, p, coordinator, observed.Record)
		}
		return zero, adminDeleteUnknown(p.binding.CommandID)
	}
	if err != nil || reservation == (Reservation{}) {
		return zero, adminDeleteFailure(ctx, err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return zero, adminDeleteUnknown(p.binding.CommandID)
	}
	//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
	defer func() { _, _ = coordinator.Abort(work, identity.UnavailableError{}) }()
	provisional, err := coordinator.ApplyFeature(ctx, work, p.command)
	if err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = coordinator.Abort(work, err)
		return s.outcome(ctx, p, result, err)
	}
	if p.denied {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		_, _ = coordinator.Abort(work, identity.ForbiddenError{})
		return zero, adminDeleteError(identity.AdminUserDeleteForbidden)
	}
	//glippy:ignore callee-drops-context -- Commit uses the original execution deadline; only failure rollback uses Abort's bounded detached cleanup.
	result, err = coordinator.Commit(work, provisional)
	return s.outcome(ctx, p, result, err)
}

func (s *AdminUserDeleteService) outcome(ctx context.Context, p *adminUserDeletePhase, result identity.CommandResult, err error) (identity.AdminUserDeleteResult, error) {
	var zero identity.AdminUserDeleteResult
	if p.denied {
		return zero, adminDeleteError(identity.AdminUserDeleteForbidden)
	}
	var typed TypedFeatureFailureError
	if errors.As(err, &typed) && typed.Code == FeatureFailureAdminDeleteSessionRefused {
		return zero, adminDeleteError(identity.AdminUserDeleteUnauthenticated)
	}
	if errors.As(err, &typed) && typed.Code == FeatureFailureAdminDeleteSoleOwner {
		return zero, adminDeleteError(identity.AdminUserDeleteSoleOwner)
	}
	if errors.As(err, &typed) && typed.Code == FeatureFailureAdminDeleteLastAdministrator {
		return zero, adminDeleteError(identity.AdminUserDeleteLastAdministrator)
	}
	if errors.As(err, &typed) && typed.Code == FeatureFailureAdminDeleteOwnershipUnbounded {
		return zero, adminDeleteError(identity.AdminUserDeleteOwnershipUnbounded)
	}
	if result.Outcome == identity.CommitOutcomeConflict || errors.As(err, new(identity.ConflictError)) {
		return zero, adminDeleteError(identity.AdminUserDeleteConflict)
	}
	if errors.As(err, new(identity.ForbiddenError)) {
		// An in-Work denial terminalizes the original command; a same-key
		// retry recovers it as the same Forbidden.
		return zero, adminDeleteError(identity.AdminUserDeleteForbidden)
	}
	// In-Work outages and interruptions the abort could journal are definite
	// NotCommitted results replayed on the original key: retry with a new key.
	// A caller deadline that leaves the abort no time to terminalize stays
	// pending and is an unknown commit for recovery.
	if result.Outcome == identity.CommitOutcomeNotCommitted {
		switch {
		case err == nil, errors.As(err, new(identity.UnavailableError)):
			return zero, adminDeleteError(identity.AdminUserDeleteUnavailable)
		case errors.As(err, new(identity.CancelledError)):
			return zero, adminDeleteError(identity.AdminUserDeleteCancelled)
		case errors.As(err, new(identity.DeadlineExceededError)):
			return zero, adminDeleteError(identity.AdminUserDeleteDeadlineExceeded)
		}
	}
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding != p.binding || result.Feature == nil || result.Feature.Operation != adminUserDeleteOperation() ||
		result.Feature.BeforeVersion != p.input.ExpectedUserVersion || result.Feature.AfterVersion != p.input.ExpectedUserVersion+1 {
		if errors.As(err, new(identity.NotCommittedError)) {
			return zero, adminDeleteFailure(ctx, err)
		}
		return zero, adminDeleteUnknown(p.binding.CommandID)
	}
	return s.committed(ctx, p)
}

const adminDeleteReceiptSQL = `SELECT reason,cascade_id,generation::text,user_version::text,authority_version::text,privacy_epoch::text,legal_hold,legal_hold_version::text,retention_policy_version::text
 FROM identity.admin_user_deletions WHERE tenant_id=$1 AND command_key=$2 AND user_id=$3 AND actor_id=$4`

// committed returns the original command's result from its own receipt.
func (s *AdminUserDeleteService) committed(ctx context.Context, p *adminUserDeletePhase) (identity.AdminUserDeleteResult, error) {
	var zero identity.AdminUserDeleteResult
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil {
		return zero, adminDeleteUnknown(p.binding.CommandID)
	}
	var reason, cascade string
	var texts [6]string
	out := identity.AdminUserDeleteResult{CommandID: p.binding.CommandID, Status: identity.RevocationPending, ManifestVersion: identity.DeletionManifestVersion}
	if err := s.pool.Raw().QueryRow(ctx, adminDeleteReceiptSQL, string(s.tenant), key, string(p.input.Target), string(p.input.Actor)).Scan(&reason, &cascade, &texts[0], &texts[1], &texts[2], &texts[3], &out.LegalHold, &texts[4], &texts[5]); err != nil {
		return zero, adminDeleteUnknown(p.binding.CommandID)
	}
	// A same-key retry with another reason is not the original command.
	if identity.PolicyReason(reason) != p.input.Reason {
		return zero, adminDeleteError(identity.AdminUserDeleteConflict)
	}
	out.CascadeID = identity.CascadeID(cascade)
	for i, target := range []*uint64{&out.Generation, &out.UserVersion, &out.AuthorityVersion, &out.PrivacyEpoch, &out.LegalHoldVersion, &out.RetentionPolicyVersion} {
		value, err := strconv.ParseUint(texts[i], 10, 64)
		if err != nil {
			return zero, adminDeleteError(identity.AdminUserDeleteUnavailable)
		}
		*target = value
	}
	if out.Validate(p.input) != nil {
		return zero, adminDeleteError(identity.AdminUserDeleteConflict)
	}
	return out, nil
}

// adopt binds p to the original command a retry observed. A retry may arrive
// after the catalog advanced: it replays the original command at the revision
// bound into it, and every other binding field must match exactly.
func (p *adminUserDeletePhase) adopt(record CommandRecord) bool {
	original := record.Binding
	original.PolicyVersion = p.binding.PolicyVersion
	if record.Feature == nil || *record.Feature != adminUserDeleteOperation() || original != p.binding || record.Binding.PolicyVersion == 0 {
		return false
	}
	p.binding, p.revision = record.Binding, authorization.Revision(record.Binding.PolicyVersion)
	return true
}

func (s *AdminUserDeleteService) terminal(ctx context.Context, p *adminUserDeletePhase, record CommandRecord, err error) (identity.AdminUserDeleteResult, error) {
	if record.Binding.CommandID != p.binding.CommandID || record.Outcome != identity.CommitOutcomeNotCommitted {
		return identity.AdminUserDeleteResult{}, adminDeleteFailure(ctx, err)
	}
	if !p.adopt(record) {
		return identity.AdminUserDeleteResult{}, adminDeleteError(identity.AdminUserDeleteConflict)
	}
	return s.outcome(ctx, p, identity.CommandResult{Binding: record.Binding, Outcome: record.Outcome}, err)
}

func (s *AdminUserDeleteService) recover(ctx context.Context, p *adminUserDeletePhase, c *Coordinator, record CommandRecord) (identity.AdminUserDeleteResult, error) {
	if !p.adopt(record) {
		return identity.AdminUserDeleteResult{}, adminDeleteError(identity.AdminUserDeleteConflict)
	}
	q, caller := s.recoveryScope(p, s.config.Coordinator.QueryPolicy)
	recovered, err := c.RecoverFeatureCommand(ctx, q, caller)
	if recovered.Outcome == identity.CommitOutcomeCommitted && err == nil {
		return s.committed(ctx, p)
	}
	return s.outcome(ctx, p, recovered, err)
}

// logDenial records a refusal made before reservation. It names the command,
// actor and target, never the key or reason.
func (s *AdminUserDeleteService) logDenial(ctx context.Context, id identity.CommandID, r identity.AdminUserDeleteRequest, rev authorization.Revision, reason string) {
	s.config.SecurityLog.LogAttrs(ctx, slog.LevelWarn, "identity.admin.user-delete.denied",
		slog.String("event", "identity.admin.user-delete.denied"),
		slog.String("reason", reason),
		slog.String("command_id", string(id)),
		slog.String("tenant_id", string(s.tenant)),
		slog.String("actor_id", string(r.Actor)),
		slog.String("target_id", string(r.Target)),
		slog.Uint64("catalog_revision", uint64(rev)),
	)
}

type adminUserDeletePhase struct {
	service  *AdminUserDeleteService
	input    identity.AdminUserDeleteRequest
	revision authorization.Revision
	// actorVersion is the actor's authority version read before the policy
	// decision; the locked read must still see it.
	actorVersion uint64
	admit        func(context.Context, Work, identity.AdminUserDeleteRequest) error
	binding      identity.CommandBinding
	command      identity.Command
	denied       bool
}

func (*adminUserDeletePhase) Descriptor() ContributorDescriptor { return adminUserDeleteDescriptor() }

func (*adminUserDeletePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{adminUserDeleteOperation()}
}

func (p *adminUserDeletePhase) lifecycle() LifecyclePlan {
	return LifecyclePlan{EventType: deletionRequestedEvent, BeforeVersion: p.input.ExpectedUserVersion, AfterVersion: p.input.ExpectedUserVersion + 1}
}

func (p *adminUserDeletePhase) ValidateFeatureCommand(command identity.Command, plan CommandPlan) error {
	invalid := identity.InvalidInputError{Field: "admin_user_delete_command"}
	if p == nil || p.service == nil || command != p.command {
		return invalid
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != p.binding || spec.Operation != adminUserDeleteOperation() {
		return invalid
	}
	feature := FeatureRegistration{Contributor: p.Descriptor(), Operation: adminUserDeleteOperation()}
	lifecycle := p.lifecycle()
	if plan.SubjectType != adminUserDeleteRecord || plan.Feature == nil || *plan.Feature != feature || plan.Lifecycle == nil || *plan.Lifecycle != lifecycle || len(plan.Audits) != 1 {
		return invalid
	}
	if a := plan.Audits[0]; a.EventType != adminUserDeleteAction || a.RetentionClass != "protected" || a.RetentionPolicyVersion != p.service.config.AuditRetentionVersion {
		return invalid
	}
	return nil
}

func (p *adminUserDeletePhase) plan(c *Coordinator, registry *ContributorRegistry) (CommandPlan, error) {
	b := p.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return CommandPlan{}, err
	}
	before, after := strconv.FormatUint(p.input.ExpectedUserVersion, 10), strconv.FormatUint(p.input.ExpectedUserVersion+1, 10)
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.service.config.Clock.Now().UTC().Truncate(time.Microsecond), Action: adminUserDeleteAction, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: adminUserDeleteRecord, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": adminUserDeleteRecord, "aggregate.before_version": before, "aggregate.after_version": after, "retention.class": "protected",
		"admin.user-delete.reason": string(p.input.Reason), "admin.user-delete.retention_policy_version": strconv.FormatUint(p.input.RetentionPolicyVersion, 10)}})
	if err != nil {
		return CommandPlan{}, err
	}
	digest, err := FeatureAuditBindingDigest(b, adminUserDeleteOperation(), adminUserDeleteRecord, record)
	if err != nil {
		return CommandPlan{}, err
	}
	lifecycle := p.lifecycle()
	return c.PrepareCommandPlan(b, p.command, CommandPlan{Contributors: registry.Descriptors(), SubjectType: adminUserDeleteRecord, Feature: &FeatureRegistration{Contributor: p.Descriptor(), Operation: adminUserDeleteOperation()}, Lifecycle: &lifecycle, Audits: []AuditPlan{{EventType: adminUserDeleteAction, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: p.service.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
}

func (p *adminUserDeletePhase) check(ctx context.Context, w Work, command identity.Command, applying bool) error {
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || command != p.command || b != p.binding || feature.Operation != adminUserDeleteOperation() {
		return identity.ForbiddenError{}
	}
	if applying {
		return w.RequireFeatureCommand(ctx, p, command)
	}
	return nil
}

func validAdminUserDeleteLifecycle(w Work) bool {
	feature, lifecycle := w.state.feature, w.state.lifecycle
	if feature == nil || lifecycle == nil || feature.Operation != adminUserDeleteOperation() || feature.Contributor != adminUserDeleteDescriptor() {
		return false
	}
	plan := lifecycle.plan
	return w.state.binding.ValidateFor(feature.Operation) == nil && w.state.subjectType == adminUserDeleteRecord &&
		plan.EventType == deletionRequestedEvent && plan.BeforeVersion > 0 && plan.EventIndex == 0 &&
		feature.Operation.ValidateRecordVersions(plan.BeforeVersion, plan.AfterVersion) == nil
}

// adminDeletePendingSQL is the self-service admission's authority-denying
// pending transition for an administrator: the same user fence, cascade and
// frozen consumer manifest, under the admin operation with no request key, for
// an active, suspended or banned target.
const adminDeletePendingSQL = `WITH blocked AS (
 UPDATE identity.users SET status='suspended',status_expires_at=NULL,privacy_disposition='deletion-pending',
 version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,
 identifier_version=identifier_version+1,credential_version=credential_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::text::numeric AND authority_version=$4::text::numeric
 AND privacy_epoch=$5::text::numeric AND legal_hold_version=$6::text::numeric AND status IN ('active','suspended','banned') AND privacy_disposition='idle'
 AND identifier_version<18446744073709551615 AND credential_version<18446744073709551615
 RETURNING tenant_id,user_id,version,authority_version,privacy_epoch
), admitted AS (
 INSERT INTO identity.deletion_cascades
 (tenant_id,user_id,cascade_id,generation,operation,command_key,request_key,manifest_version,manifest_fingerprint,
 user_version,authority_version,privacy_epoch,retention_policy_version,trigger_event_id,requested_at,state)
 SELECT tenant_id,user_id,$7,1,'identity.admin.user-delete',$8,NULL,'identity-lifecycle-consumers-v1',$9,
 version,authority_version,privacy_epoch,$10::text::numeric,$11,$12,'pending' FROM blocked
 RETURNING tenant_id,cascade_id,generation
)
 INSERT INTO identity.deletion_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT a.tenant_id,a.cascade_id,a.generation,c.ordinality-1,c.entry->>'consumer_id',
 (c.entry->>'contract_version')::bigint,decode(c.entry->>'contract_fingerprint','hex')
 FROM admitted a CROSS JOIN jsonb_array_elements($13::text::jsonb) WITH ORDINALITY AS c(entry,ordinality)`

// ApplyFeature rechecks session custody, locks the catalog revision, asks the
// organization owner for sole ownership, locks the actor and target users,
// rechecks the actor's authority and the target's fence, refuses deleting the
// last active administrator, clears the target's role assignment and admits
// the pending identity_delete cascade with its original receipt.
//
// Lock order: the administrator's session rows (FOR SHARE, through admit),
// the catalog revision (FOR UPDATE), the organization owner rows (FOR SHARE,
// through Ownership), both users rows in user ID order (FOR UPDATE), then the
// other administrator holders' users rows in user ID order (FOR SHARE).
//
// The last-administrator invariant rests on the holder locks: each counted
// holder's users row is share-locked before it is counted, so any change to
// it (suspend, ban, deletion, anonymization) waits for this Work or is seen
// committed. Two deletions of the last two holders never reach the holder
// locks together: the exclusive catalog lock, taken first, admits one at a
// time, so the second counts after the first commits and refuses. The
// catalog lock also serializes deletions against role sets, which change
// holders' assignments without touching users rows; a role set takes the
// catalog revision before its user rows too, so the two cannot deadlock. Admin deletions are rare, so briefly
// blocking role sets in other tenants is accepted. Neither guarantee relies on
// the kernel's per-tenant Work lock.
func (p *adminUserDeletePhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.check(ctx, w, command, true); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.admit != nil {
		err := p.admit(ctx, w, p.input)
		switch {
		case errors.As(err, new(identity.ForbiddenError)):
			return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminDeleteSessionRefused)
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			// Keep the cancellation class so the abort journals it.
			return identity.FeatureReceipt{}, err
		case err != nil:
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
	}
	s := p.service
	role, err := s.config.Catalog.LockAdministrators(ctx, w, p.revision)
	switch {
	case errors.Is(err, authorization.ErrRevisionConflict):
		// The catalog revision the policy decided at is no longer current.
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return identity.FeatureReceipt{}, err
	case err != nil || role == "":
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	sole, err := s.config.Ownership.SoleOrganizationOwner(ctx, w, s.tenant, p.input.Target)
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return identity.FeatureReceipt{}, err
	case errors.Is(err, ErrAdminDeleteOwnershipUnbounded):
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminDeleteOwnershipUnbounded)
	case errors.As(err, new(identity.ConflictError)):
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
	case err != nil:
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	case sole:
		return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminDeleteSoleOwner)
	}
	tenant := string(s.tenant)
	users := []identity.UserID{p.input.Actor, p.input.Target}
	slices.Sort(users)
	var actorVersion uint64
	var actorStatus string
	var target adminDeleteTarget
	for _, user := range users {
		if user == p.input.Actor {
			if actorVersion, actorStatus, err = lockAdminUser(ctx, w, tenant, user); err != nil {
				return identity.FeatureReceipt{}, err
			}
			continue
		}
		if target, err = lockAdminDeleteTarget(ctx, w, tenant, user); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if actorStatus != string(identity.StatusActive) {
		p.denied = true
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	// Conflict causes here: the actor's authority version moved after the
	// policy decision (a demotion or other authority change committed in
	// between), or the target's fence no longer matches the request.
	if actorVersion != p.actorVersion || !target.admits(p.input) {
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	// A separate statement after the locks reads the assignments committed
	// before them, including a deletion that waited on the catalog lock.
	assignment, err := readAdminAssignment(ctx, w, tenant, p.input.Target)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	// Only an active holder counts as an administrator, so only deleting one
	// can remove the last.
	if target.status == string(identity.StatusActive) && slices.Contains(assignment.roles, role) {
		others, err := lockOtherAdministrators(ctx, w, tenant, p.input.Target, role)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if others == 0 {
			return identity.FeatureReceipt{}, w.DenyFeature(ctx, p, command, FeatureFailureAdminDeleteLastAdministrator)
		}
	}
	if _, err := w.Exec(ctx, `DELETE FROM identity.user_role_assignments WHERE tenant_id=$1 AND user_id=$2`, tenant, string(p.input.Target)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return p.admitCascade(ctx, w, target)
}

func (p *adminUserDeletePhase) admitCascade(ctx context.Context, w Work, target adminDeleteTarget) (identity.FeatureReceipt, error) {
	s := p.service
	if !validAdminUserDeleteLifecycle(w) {
		return identity.FeatureReceipt{}, w.fail(ctx, invalidLifecycle())
	}
	id, err := identity.NewCascadeID()
	if err != nil {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	event, err := w.bindLifecycleCascade(ctx, id, 1)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil {
		return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "admin_user_delete_command"}
	}
	r := p.input
	manifest := sha256.Sum256([]byte(s.snapshot))
	n, err := w.Exec(ctx, adminDeletePendingSQL, string(s.tenant), string(r.Target), strconv.FormatUint(r.ExpectedUserVersion, 10), strconv.FormatUint(r.ExpectedAuthorityVersion, 10),
		strconv.FormatUint(r.ExpectedPrivacyEpoch, 10), strconv.FormatUint(r.ExpectedLegalHoldVersion, 10), string(id), key, manifest[:], strconv.FormatUint(r.RetentionPolicyVersion, 10), event, now, s.snapshot)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != int64(len(identity.DeletionConsumers())) {
		return identity.FeatureReceipt{}, identity.ConflictError{CommandID: p.binding.CommandID}
	}
	// Work accepts only plain argument types: a nil any is SQL NULL.
	// Only a suspension or ban has an expiry; an active target's prior status
	// carries none, even if a stale value is stored.
	var expires any
	if target.expires != nil && target.status != string(identity.StatusActive) {
		expires = target.expires.UTC()
	}
	if _, err := w.Exec(ctx, `INSERT INTO identity.admin_user_deletions(tenant_id,command_key,operation,user_id,actor_id,reason,cascade_id,generation,user_version,authority_version,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,prior_status,prior_status_expires_at,committed_at)
 VALUES($1,$2,'identity.admin.user-delete',$3,$4,$5,$6,1,$7::text::numeric,$8::text::numeric,$9::text::numeric,$10,$11::text::numeric,$12::text::numeric,$14,$15,$13)`,
		string(s.tenant), key, string(r.Target), string(r.Actor), string(r.Reason), string(id), strconv.FormatUint(r.ExpectedUserVersion+1, 10), strconv.FormatUint(r.ExpectedAuthorityVersion+1, 10),
		strconv.FormatUint(r.ExpectedPrivacyEpoch+1, 10), target.hold, strconv.FormatUint(r.ExpectedLegalHoldVersion, 10), strconv.FormatUint(r.RetentionPolicyVersion, 10), now, target.status, expires); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: adminUserDeleteOperation(), BeforeVersion: r.ExpectedUserVersion, AfterVersion: r.ExpectedUserVersion + 1}, nil
}

func lockAdminDeleteTarget(ctx context.Context, w Work, tenant string, user identity.UserID) (adminDeleteTarget, error) {
	rows, err := w.Query(ctx, adminDeleteTargetSQL+` FOR UPDATE`, tenant, string(user))
	if err != nil {
		return adminDeleteTarget{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return adminDeleteTarget{}, err
		}
		return adminDeleteTarget{}, identity.ConflictError{}
	}
	t, err := scanAdminDeleteTarget(rows)
	if err != nil || rows.Next() || rows.Err() != nil {
		return adminDeleteTarget{}, identity.UnavailableError{}
	}
	return t, nil
}

// lockOtherAdministrators locks every other holder of role in tenant FOR
// SHARE, in user ID order, and counts the active, non-pending ones. The lock
// holds until the Work ends, so a concurrent suspend, ban, deletion or
// anonymization of a counted holder, which updates its users row, waits for
// this deletion or is seen committed here; it cannot change a counted
// holder between the count and the commit.
func lockOtherAdministrators(ctx context.Context, w Work, tenant string, target identity.UserID, role authorization.RoleID) (int64, error) {
	rows, err := w.Query(ctx, `SELECT u.status,u.privacy_disposition FROM identity.users u JOIN identity.user_role_assignments a USING(tenant_id,user_id)
 WHERE a.tenant_id=$1 AND a.user_id<>$2 AND a.role_ids @> jsonb_build_array($3::text) ORDER BY u.user_id FOR SHARE OF u`, tenant, string(target), string(role))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var count int64
	for rows.Next() {
		var status, disposition string
		if rows.Scan(&status, &disposition) != nil {
			return 0, identity.UnavailableError{}
		}
		if status == string(identity.StatusActive) && disposition == "idle" {
			count++
		}
	}
	if rows.Err() != nil {
		return 0, identity.UnavailableError{}
	}
	return count, nil
}

func (p *adminUserDeletePhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return p.check(ctx, w, command, false)
}

func (p *adminUserDeletePhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || feature.Operation != adminUserDeleteOperation() {
		return RecoveryUnknown, identity.InvalidInputError{Field: "admin_user_delete_recovery"}
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil {
		return RecoveryUnknown, identity.InvalidInputError{Field: "admin_user_delete_recovery"}
	}
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.admin_user_deletions WHERE tenant_id=$1 AND command_key=$2)`, string(b.TenantID), key)
	if err != nil {
		return RecoveryUnknown, err
	}
	defer rows.Close()
	var exists bool
	if !rows.Next() || rows.Scan(&exists) != nil || rows.Next() || rows.Err() != nil {
		return RecoveryUnknown, identity.UnavailableError{}
	}
	if exists {
		return RecoveryCommitted, nil
	}
	return RecoveryNotCommitted, nil
}

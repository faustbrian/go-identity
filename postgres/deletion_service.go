package postgres

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// DeletionPrimaryAdmission is opaque native password/session custody. Checking
// must use the exact original native session and primary authority in the
// borrowed Work; consuming additionally burns the original password record.
// Implementations belong to trusted native composition, never request inputs.
type DeletionPrimaryAdmission interface {
	Deadline() (time.Time, error)
	CheckDeletion(context.Context, DeletionAdmissionWork) error
}

// DeletionPreparedConfirmation is the existing native issuer's original batch.
// Transfer is permitted only after the request owner proves a new commit. An
// unknown result discards it; recovery never reconstructs or redelivers a bearer.
type DeletionPreparedConfirmation interface {
	Plan() (CapabilityIssuancePlan, error)
	Grants() ([]capability.Grant, error)
	TransferForDelivery(context.Context, uint16, func(context.Context, []byte) error) error
}

// DeletionCapabilityIssuer extends the existing issuance participant only with
// exact original-issuance observation and typed deletion confirmation mapping.
// The same registered native instance owns replay keys and all use transitions.
type DeletionCapabilityIssuer interface {
	CapabilityIssuanceContributor
	ReadIssuanceOrigin(context.Context, *database.Pool, capability.Proof, capability.Purpose) (capability.Grant, identity.CommandID, uint32, error)
	PrepareDeletionConsumption(context.Context, identity.Command, capability.Proof, uint32) (CapabilityPlan, error)
}

// DeletionServiceConfig selects the finite password-cookie request/confirm
// profile. Adapters are native owners fixed at trusted startup, not caller
// callbacks. Request proof and confirmation checks share original native scope.
// Ownership is required: it is the same organization ownership port, and
// should be the same instance, that administrator user deletion composes, so
// both refuse the sole owner of an organization in any state alike. A
// composition without organizations passes a port that always answers false.
type DeletionServiceConfig[Authentication any] struct {
	RetentionPolicyVersion uint64
	ConsumerContracts      map[string]StatusConsumerContract
	Issuer                 DeletionCapabilityIssuer
	Ownership              AdminUserDeleteOwnership
	PreparePassword        func(context.Context, identity.DeletionRequestCommandSpec, Authentication) (DeletionPrimaryAdmission, error)
	PrepareSession         func(context.Context, identity.DeletionRequestCommandSpec, Authentication) (DeletionPrimaryAdmission, error)
	PrepareConfirmation    func(context.Context, identity.DeletionRequestCommandSpec, time.Time) (DeletionPreparedConfirmation, error)
}

// DeletionService owns only request issuance and authority-denying pending
// confirmation through the original coordinator. It has no terminalizer, hard
// delete, erasure worker, transaction escape or independent replay authority.
type DeletionService[Authentication any] struct {
	owner    *CreationUnitOfWork
	config   DeletionServiceConfig[Authentication]
	snapshot string
	manifest [32]byte
}

type deletionWorkProgress struct {
	admitted bool
	deadline time.Time
	request  *identity.DeletionRequestReceipt
	receipt  *identity.DeletionReceipt
}

// NewDeletionService freezes exact native roles without I/O. Apply the forward
// deletion, password proof and capability schemas before first use. Callers own
// the borrowed pool and must keep configured concurrency-safe owners alive.
func NewDeletionService[Authentication any](c *Coordinator, r *Repository, config DeletionServiceConfig[Authentication]) (*DeletionService[Authentication], error) {
	owner, err := NewCreationUnitOfWork(c, r, CreationUnitOfWorkConfig{RetentionPolicyVersion: config.RetentionPolicyVersion})
	if err != nil {
		return nil, err
	}
	if c.admissionPolicy == nil || c.queryPolicy == nil || config.PreparePassword == nil || config.PrepareSession == nil || config.PrepareConfirmation == nil || nilQueryDependency(config.Issuer) || nilQueryDependency(config.Ownership) {
		return nil, coordinatorError()
	}
	entries, err := c.registry.selectContributors([]ContributorDescriptor{config.Issuer.Descriptor(), {Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1}})
	if err != nil || !sameParticipant(entries[0].contributor, config.Issuer) {
		return nil, invalidPlan()
	}
	if _, ok := entries[1].contributor.(CapabilityExecutionContributor); !ok {
		return nil, invalidPlan()
	}
	snapshot, err := freezeDeletionConsumers(config.ConsumerContracts)
	if err != nil {
		return nil, err
	}
	manifest, err := DeletionConsumerManifestDigest(config.ConsumerContracts)
	if err != nil {
		return nil, err
	}
	config.ConsumerContracts = nil
	return &DeletionService[Authentication]{owner: owner, config: config, snapshot: snapshot, manifest: manifest}, nil
}

func (*DeletionService[Authentication]) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DeletionService(redacted)"))
}
func (*DeletionService[Authentication]) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

// Request consumes native password verification and issues one confirmation
// capability atomically with its protected audit and original journal. The
// identity remains active until Confirm. A replay returns only the original
// receipt; it cannot reissue or redeliver the bearer.
func (s *DeletionService[Authentication]) Request(ctx context.Context, command identity.Command, input Authentication) (result identity.CommandResult, proof capability.Proof, err error) {
	if s == nil || s.owner == nil || ctx == nil {
		return result, proof, invalidWork()
	}
	defer func() { err = deletionRefusal(err) }()
	spec, ok := command.RequestDeletion()
	if !ok || !s.matches(spec) {
		return result, proof, identity.ForbiddenError{}
	}
	c := s.owner.coordinator
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	primary, err := s.config.PreparePassword(bounded, spec, input)
	if err != nil {
		return result, proof, err
	}
	if nilQueryDependency(primary) {
		return result, proof, identity.ForbiddenError{}
	}
	deadline, err := primary.Deadline()
	if err != nil || deadline.IsZero() {
		return result, proof, identity.ForbiddenError{}
	}
	bounded, cancelProof := context.WithDeadline(bounded, deadline)
	defer cancelProof()
	prior, found, err := s.readCurrentRequest(bounded, spec, primary)
	if err != nil || found {
		return prior, proof, err
	}
	prepared, err := s.config.PrepareConfirmation(bounded, spec, deadline)
	if err != nil {
		return result, proof, err
	}
	if nilQueryDependency(prepared) {
		return result, proof, invalidPlan()
	}
	//glippy:ignore callee-drops-context -- Original bearer disposal must survive caller cancellation; the helper bounds it with maximumDuration.
	defer discardDeletionConfirmation(prepared, c.maximumDuration)
	issuance, err := prepared.Plan()
	if err != nil || len(issuance.Grants) != 1 {
		return result, proof, invalidPlan()
	}
	grants, err := prepared.Grants()
	if err != nil || len(grants) != 1 || issuance.Grants[0].Purpose != identity.DeletionConfirmOperation ||
		issuance.Grants[0].ProofFingerprint != grants[0].EnvelopeDigest() || issuance.Grants[0].ExpiresAt.After(deadline) {
		return result, proof, invalidPlan()
	}
	p := grants[0].Payload()
	if len(p.Audiences) != 1 {
		return result, proof, invalidPlan()
	}
	wanted, err := identity.BuildDeletionConfirmationPayload(spec, p.Issuer, p.Audiences[0], p.IssuedAt, p.ExpiresAt)
	if err != nil || p.Operation != wanted.Operation || p.Subject != wanted.Subject || p.Tenant != wanted.Tenant || p.Resource != wanted.Resource ||
		p.MaxUses != 1 || p.Bearer || len(p.Audiences) != 1 || len(p.Caveats) != 1 || p.Caveats["deletion_intent"] != wanted.Caveats["deletion_intent"] {
		return result, proof, invalidPlan()
	}
	plan, err := s.plan(bounded, spec.Binding, 0, 1, nil, &issuance)
	if err != nil {
		return result, proof, err
	}
	r, res, err := s.reserve(bounded, command, spec.Binding, plan)
	result = res
	if err != nil || r.state == nil {
		result, err = s.terminalReplay(bounded, spec.Binding, result, err)
		return result, proof, err
	}
	w, err := c.Begin(bounded, r)
	if err != nil {
		return unknownDeletion(spec.Binding), proof, identity.UnknownCommitError{CommandID: spec.Binding.CommandID}
	}
	defer func() {
		if !w.state.closed {
			//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
			result, err = c.Abort(w, identity.UnavailableError{})
		}
	}()
	w.state.deletion = &deletionWorkProgress{deadline: deadline}
	// A definite refusal inside Work, such as a spent password proof, is
	// journaled as denied, not reported as an outage.
	if err = stageDeletionAbortAudits(bounded, w, 0, deletionRequestAbortClasses); err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = c.Abort(w, err)
		return result, proof, err
	}
	if err = runDeletionAdmission(bounded, w, spec, true, primary.CheckDeletion); err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = c.Abort(w, err)
		return result, proof, err
	}
	if err = s.refuseSoleOwner(bounded, w, spec); err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = c.Abort(w, err)
		return result, proof, err
	}
	w.state.deletion.admitted = true
	receipt, err := persistDeletionRequest(bounded, w, spec, issuance.Grants[0].ExpiresAt)
	if err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = c.Abort(w, err)
		return result, proof, err
	}
	if err = w.StageCapabilityIssuanceFor(s.config.Issuer, 0, grants[0]); err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = c.Abort(w, err)
		return result, proof, err
	}
	success, err := s.stageSuccess(bounded, w, 0, 1)
	if err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		result, err = c.Abort(w, err)
		return result, proof, err
	}
	//glippy:ignore callee-drops-context -- Commit uses the original execution deadline; only failure rollback uses Abort's bounded detached cleanup.
	result, err = c.Commit(w, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: success.ID(), DeletionRequest: &receipt})
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		return result, proof, err
	}
	err = prepared.TransferForDelivery(bounded, 0, func(_ context.Context, raw []byte) error {
		var e error
		proof, e = capability.ParseProof(string(raw), capability.DefaultLimits())
		return e
	})
	if err != nil {
		return result, capability.Proof{}, identity.UnavailableError{}
	}
	return result, proof, nil
}

// refuseSoleOwner asks the organization ownership port, inside the deletion's
// Work after the user row is locked, whether the user is the sole owner of an
// organization in any state. The port share-locks what it reads, so no owner
// change commits between the check and the deletion. A sole owner and an
// unbounded ownership read each stage their journaled refusal; a port
// conflict is a definite conflict; cancellation keeps its class; any other
// failure refuses as an outage. None skips the check.
func (s *DeletionService[Authentication]) refuseSoleOwner(ctx context.Context, w Work, spec identity.DeletionRequestCommandSpec) error {
	sole, err := s.config.Ownership.SoleOrganizationOwner(ctx, w, spec.Binding.TenantID, spec.Binding.UserID)
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, ErrAdminDeleteOwnershipUnbounded):
		return refuseDeletion(ctx, w, FeatureFailureDeletionOwnershipUnbounded)
	case errors.As(err, new(identity.ConflictError)):
		return w.fail(ctx, identity.ConflictError{})
	case err != nil:
		return w.fail(ctx, identity.UnavailableError{})
	case sole:
		return refuseDeletion(ctx, w, FeatureFailureDeletionSoleOwner)
	}
	return nil
}

// refuseDeletion fails the Work as a conflict carrying the deletion owner's
// journaled refusal code.
func refuseDeletion(ctx context.Context, w Work, code FeatureFailureCode) error {
	if w.state.featureFailure != 0 {
		return w.fail(ctx, invalidWork())
	}
	err := w.fail(ctx, identity.ConflictError{})
	if errors.As(err, new(identity.ConflictError)) {
		w.state.featureFailure = code
	}
	return err
}

// deletionRefusal answers a journaled deletion refusal, first time or
// replayed, as its identity error.
func deletionRefusal(err error) error {
	var typed TypedFeatureFailureError
	switch {
	case !errors.As(err, &typed):
		return err
	case typed.Code == FeatureFailureDeletionSoleOwner:
		return identity.SoleOrganizationOwnerError{}
	case typed.Code == FeatureFailureDeletionOwnershipUnbounded:
		return identity.OrganizationOwnershipUnboundedError{}
	}
	return err
}

func discardDeletionConfirmation(prepared DeletionPreparedConfirmation, timeout time.Duration) {
	//glippy:ignore context/no-background -- Original bearer disposal must survive caller cancellation; this root receives the configured finite cleanup timeout.
	cleanup, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = prepared.TransferForDelivery(cleanup, 0, func(context.Context, []byte) error { return nil })
}

// Confirm validates original issuer custody, current same-session authority and
// the exact committed request before consuming the capability in the original
// Work. It advances local identity epochs and persists every required consumer
// as pending. Identity records remain; no deleted event or completion exists.
func (s *DeletionService[Authentication]) Confirm(ctx context.Context, command identity.Command, input Authentication) (result identity.CommandResult, err error) {
	if s == nil || s.owner == nil || ctx == nil {
		return result, invalidWork()
	}
	defer func() { err = deletionRefusal(err) }()
	spec, ok := command.ConfirmDeletion()
	proof, hasProof := command.DeletionConfirmationProof()
	// An outage inside Work leaves the journal pending: the outcome is
	// unknown, and repeating the same confirmation takes the reservation over.
	defer func() {
		if err != nil && result.Outcome == identity.CommitOutcomeUnknown {
			err = identity.UnknownCommitError{CommandID: spec.Binding.CommandID}
		}
	}()
	if !ok || !hasProof || !s.matches(spec.Request) {
		return result, identity.ForbiddenError{}
	}
	c := s.owner.coordinator
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	primary, err := s.config.PrepareSession(bounded, spec.Request, input)
	if err != nil {
		return result, err
	}
	if nilQueryDependency(primary) {
		return result, identity.ForbiddenError{}
	}
	deadline, err := primary.Deadline()
	if err != nil || deadline.IsZero() {
		return result, identity.ForbiddenError{}
	}
	deadline = minDeletionTime(deadline, spec.Grant.Payload().ExpiresAt)
	bounded, stopProof := context.WithDeadline(bounded, deadline)
	defer stopProof()
	prior, found, err := s.readCurrentRequest(bounded, spec.Request, primary)
	if err != nil {
		return result, err
	}
	if !found || prior.Outcome != identity.CommitOutcomeCommitted {
		return result, identity.ForbiddenError{}
	}
	capabilityPlan, err := s.prepareConfirmationConsumption(bounded, command, spec, proof)
	if err != nil {
		return result, err
	}
	lifecycle := LifecyclePlan{EventType: deletionRequestedEvent, BeforeVersion: spec.Request.ExpectedUserVersion, AfterVersion: spec.Request.ExpectedUserVersion + 1}
	plan, err := s.plan(bounded, spec.Binding, lifecycle.BeforeVersion, lifecycle.AfterVersion, &lifecycle, nil)
	if err != nil {
		return result, err
	}
	plan.Capability = &capabilityPlan
	plan.Contributors = append(plan.Contributors, ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1})
	r, res, err := s.reserve(bounded, command, spec.Binding, plan)
	result = res
	if err != nil || r.state == nil {
		return s.terminalReplay(bounded, spec.Binding, result, err)
	}
	w, err := c.Begin(bounded, r)
	if err != nil {
		return unknownDeletion(spec.Binding), identity.UnknownCommitError{CommandID: spec.Binding.CommandID}
	}
	defer func() {
		if !w.state.closed {
			//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
			result, err = c.Abort(w, identity.UnavailableError{})
		}
	}()
	w.state.deletion = &deletionWorkProgress{deadline: deadline}
	if err = stageDeletionAbortAudits(bounded, w, lifecycle.BeforeVersion, deletionConfirmAbortClasses); err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		return c.Abort(w, err)
	}
	if err = runDeletionAdmission(bounded, w, spec.Request, false, primary.CheckDeletion); err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		return c.Abort(w, err)
	}
	if err = requireDeletionRequest(bounded, w, spec); err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		return c.Abort(w, err)
	}
	// Ownership may have changed since the request: this check, in the Work
	// that would admit the deletion, is the authoritative one.
	if err = s.refuseSoleOwner(bounded, w, spec.Request); err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		return c.Abort(w, err)
	}
	if err = c.runCapabilityExecution(bounded, w, false); err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		return c.Abort(w, err)
	}
	w.state.deletion.admitted = true
	receipt, err := admitDeletionPending(bounded, w, spec, s.snapshot)
	if err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		return c.Abort(w, err)
	}
	success, err := s.stageSuccess(bounded, w, lifecycle.BeforeVersion, lifecycle.AfterVersion)
	if err != nil {
		//glippy:ignore callee-drops-context -- Abort must survive caller cancellation and bounds rollback/terminalization with maximumDuration.
		return c.Abort(w, err)
	}
	//glippy:ignore callee-drops-context -- Commit uses the original execution deadline; only failure rollback uses Abort's bounded detached cleanup.
	return c.Commit(w, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: success.ID(), Deletion: &receipt})
}

func (s *DeletionService[Authentication]) prepareConfirmationConsumption(ctx context.Context, command identity.Command, spec identity.DeletionConfirmCommandSpec, proof capability.Proof) (CapabilityPlan, error) {
	grant, origin, version, err := s.config.Issuer.ReadIssuanceOrigin(ctx, s.owner.coordinator.pool, proof, identity.DeletionConfirmOperation)
	if err != nil {
		return CapabilityPlan{}, err
	}
	if origin != spec.Request.Binding.CommandID || version == 0 || grant.EnvelopeDigest() != spec.Grant.EnvelopeDigest() {
		return CapabilityPlan{}, identity.ForbiddenError{}
	}
	return s.config.Issuer.PrepareDeletionConsumption(ctx, command, proof, version)
}

func minDeletionTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// Current primary checks precede original-receipt observation as well as a new
// reservation. A valid old cookie or historical signed record cannot disclose
// committed results after identity/global/tenant/session authority was revoked.
func (s *DeletionService[Authentication]) readCurrentRequest(ctx context.Context, spec identity.DeletionRequestCommandSpec, primary DeletionPrimaryAdmission) (identity.CommandResult, bool, error) {
	var zero identity.CommandResult
	c := s.owner.coordinator
	tx, err := c.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, false, readFailure(ctx, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- Rollback must survive caller cancellation; maximumDuration bounds this detached cleanup.
		cleanup, cancel := context.WithTimeout(context.Background(), c.maximumDuration)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	bounded, cancel := context.WithCancel(ctx)
	w := Work{state: &workState{tx: tx, ctx: bounded, cancel: cancel, binding: spec.Binding, generation: 1, registry: c.registry.state}}
	defer invalidateWork(w)
	if err := configureKernelWork(bounded, w); err != nil {
		return zero, false, err
	}
	if err := runDeletionAdmission(bounded, w, spec, false, primary.CheckDeletion); err != nil {
		return zero, false, err
	}
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(spec.Binding.CommandID))
	observed, err := readRecoveryObservation(bounded, tx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, readFailure(bounded, err)
	}
	if observed.retired || observed.fingerprintKeyVersion <= 0 || observed.fingerprintKeyVersion > 4294967295 {
		return zero, true, identity.ConflictError{}
	}
	fingerprintKey, ok := c.keys.retained[uint32(observed.fingerprintKeyVersion)]
	if !ok {
		return zero, true, identity.UnavailableError{}
	}
	command, err := identity.NewDeletionRequestCommand(spec)
	if err != nil {
		return zero, true, err
	}
	//glippy:ignore callee-drops-context -- This closed deletion command uses only the synchronous in-memory codec, never the OAuth callback codecs.
	claim, err := prepareClaim(command, fingerprintKey)
	if err != nil {
		return zero, true, err
	}
	fingerprint := claimFingerprint(fingerprintKey, claim.canonical)
	if !hmac.Equal(fingerprint[:], observed.fingerprint) {
		return zero, true, identity.ConflictError{}
	}
	result, err := commandReceipt(creationRecoveryQuery(spec.Binding), observed, nil)
	if err != nil {
		return zero, true, err
	}
	if result.Binding != spec.Binding {
		return zero, true, identity.ForbiddenError{}
	}
	if result.Outcome == identity.CommitOutcomeCommitted {
		digest, _ := identity.DeletionIntentDigest(spec)
		if result.DeletionRequest == nil || result.DeletionRequest.IntentDigest != digest {
			return zero, true, identity.UnavailableError{}
		}
	}
	return result, true, nil
}
func unknownDeletion(b identity.CommandBinding) identity.CommandResult {
	return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}
}

func (s *DeletionService[Authentication]) matches(r identity.DeletionRequestCommandSpec) bool {
	return r.ConsumerManifestSHA256 == s.manifest && r.RetentionPolicyVersion == s.owner.retention && r.Binding.PolicyVersion == s.owner.coordinator.admissionPolicy.PolicyVersion
}

func (s *DeletionService[Authentication]) plan(ctx context.Context, b identity.CommandBinding, before, after uint64, lifecycle *LifecyclePlan, issuance *CapabilityIssuancePlan) (CommandPlan, error) {
	seed, err := securityMutationAudit(ctx, b, before, after, time.Now().UTC().Truncate(time.Microsecond), "committed", b.OperationID, "user", string(b.UserID), "protected", false)
	if err != nil {
		return CommandPlan{}, err
	}
	digest, err := AuditBindingDigest(b, seed)
	if err != nil {
		return CommandPlan{}, err
	}
	contributors := slices.Clone(s.owner.contributors)
	if lifecycle == nil {
		contributors = slices.DeleteFunc(contributors, func(d ContributorDescriptor) bool { return d.Owner == "outbox/postgres" })
	}
	if issuance != nil {
		contributors = append(contributors, issuance.Contributor)
	}
	return CommandPlan{Contributors: contributors, Lifecycle: lifecycle, CapabilityIssuance: issuance,
		Audits: []AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: s.owner.retention, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}, nil
}

func (s *DeletionService[Authentication]) reserve(ctx context.Context, command identity.Command, b identity.CommandBinding, plan CommandPlan) (Reservation, identity.CommandResult, error) {
	c := s.owner.coordinator
	//glippy:ignore callee-drops-context -- Request and Confirm supply only closed deletion commands, whose synchronous codec never selects OAuth callbacks.
	claim, err := prepareClaim(command, c.keys.retained[c.keys.current])
	if err != nil {
		return Reservation{}, identity.CommandResult{}, err
	}
	return c.reservePreparedCommand(ctx, b, command, claim, plan, nil, nil)
}

func (s *DeletionService[Authentication]) stageSuccess(ctx context.Context, w Work, before, after uint64) (audit.Record, error) {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return audit.Record{}, err
	}
	record, err := securityMutationAudit(ctx, w.state.binding, before, after, now, "committed", w.state.binding.OperationID, "user", string(w.state.binding.UserID), "protected", false)
	if err != nil {
		return audit.Record{}, err
	}
	if err = w.StageAudit(0, record); err != nil {
		return audit.Record{}, err
	}
	return record, nil
}

func requireDeletionFresh(ctx context.Context, w Work) error {
	p := w.state.deletion
	if p == nil || !p.admitted || p.deadline.IsZero() {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.deadline) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}

// A request journals every abort class: a retry uses a new key. A
// confirmation journals only definite refusals, which spend it. An outage
// class stays unstaged, so Abort answers unknown and leaves the journal
// pending with the capability reserved: repeating the same confirmation
// takes the reservation over and runs again.
var (
	deletionRequestAbortClasses = []string{"denied", "conflict", "cancelled", "deadline-exceeded", "dependency-failure"}
	deletionConfirmAbortClasses = []string{"denied", "conflict"}
)

// stageDeletionAbortAudits prepares the no-change audit each listed abort
// class journals, so a refusal inside Work answers as itself.
func stageDeletionAbortAudits(ctx context.Context, w Work, before uint64, classes []string) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	w.state.execution.abortAudits = make(map[string]audit.Record, len(classes))
	for _, class := range classes {
		record, err := securityMutationAudit(ctx, w.state.binding, before, before, now, class, w.state.binding.OperationID, "user", string(w.state.binding.UserID), "protected", false)
		if err != nil {
			return err
		}
		w.state.execution.abortAudits[class] = record
	}
	return nil
}

// terminalReplay answers a replayed aborted command with its journaled class.
// Reservation returns such a replay as NotCommitted without an error; the
// class-carrying receipt read restores ForbiddenError for a denial and
// UnavailableError, CancelledError or DeadlineExceededError for the others.
func (s *DeletionService[Authentication]) terminalReplay(ctx context.Context, b identity.CommandBinding, result identity.CommandResult, err error) (identity.CommandResult, error) {
	if err != nil || result.Outcome != identity.CommitOutcomeNotCommitted {
		return result, err
	}
	c := s.owner.coordinator
	tx, err := c.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return result, readFailure(ctx, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- Rollback must survive caller cancellation; maximumDuration bounds this detached cleanup.
		cleanup, cancel := context.WithTimeout(context.Background(), c.maximumDuration)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	observed, err := readRecoveryObservation(ctx, tx, key)
	if err != nil {
		return result, readFailure(ctx, err)
	}
	replayed, err := commandReceipt(creationRecoveryQuery(b), observed, nil)
	if replayed.Binding != b || replayed.Outcome != identity.CommitOutcomeNotCommitted {
		return result, identity.UnavailableError{}
	}
	return replayed, err
}

package postgres

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"reflect"
	"slices"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// PrivacyExportUnitOfWorkConfig selects the active snapshot key, older keys
// retained for authorized receipt recovery and the protected audit policy.
// An explicit local keyring is required if any staged projection is selected.
type PrivacyExportUnitOfWorkConfig struct {
	EvidenceKey            identity.PrivacyExportEvidenceKey
	RetainedEvidenceKeys   []identity.PrivacyExportEvidenceKey
	WrappingKeyReference   string
	WrappingKeys           map[string][]byte
	RetentionPolicyVersion uint64
}

func (PrivacyExportUnitOfWorkConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PrivacyExportUnitOfWorkConfig(redacted)"))
}

func (PrivacyExportUnitOfWorkConfig) MarshalJSON() ([]byte, error) { return nil, coordinatorError() }

// PrivacyExportUnitOfWork is the closed native owner for a queued request. It
// accepts only original self-service proof custody. It owns no routes, proof
// issuance, worker, publication, download or erasure authority.
type PrivacyExportUnitOfWork struct {
	coordinator *Coordinator
	active      identity.PrivacyExportEvidenceKey
	keys        []identity.PrivacyExportEvidenceKey
	fragments   *privacyExportFragmentCipher
	retention   uint64
}

var _ identity.UnitOfWork = (*PrivacyExportUnitOfWork)(nil)

var privacyExportEffectDescriptors = [...]ContributorDescriptor{
	{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
	{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
	{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1},
}

// NewPrivacyExportUnitOfWork freezes exact participant roles and keys without
// opening a database transaction. Registration is not session or caller proof.
func NewPrivacyExportUnitOfWork(c *Coordinator, config PrivacyExportUnitOfWorkConfig) (*PrivacyExportUnitOfWork, error) {
	zero := identity.PrivacyExportEvidenceKey{}
	if c == nil || c.registry == nil || c.registry.state == nil || c.pool == nil || c.pool.Raw() == nil || c.maximumDuration <= 0 ||
		config.EvidenceKey == zero || config.RetentionPolicyVersion == 0 || len(config.RetainedEvidenceKeys) > 31 {
		return nil, coordinatorError()
	}
	keys := append([]identity.PrivacyExportEvidenceKey{config.EvidenceKey}, config.RetainedEvidenceKeys...)
	for i, key := range keys {
		if key == zero || slices.Contains(keys[:i], key) {
			return nil, coordinatorError()
		}
	}
	entries, err := c.registry.selectContributors(privacyExportEffectDescriptors[:])
	if err != nil {
		return nil, coordinatorError()
	}
	if _, ok := entries[0].contributor.(*Repository); !ok {
		return nil, coordinatorError()
	}
	if _, ok := entries[1].contributor.(AuditContributor); !ok {
		return nil, coordinatorError()
	}
	if _, ok := capabilityReservationParticipant(entries[2].contributor); !ok {
		return nil, coordinatorError()
	}
	if p, ok := entries[2].contributor.(CapabilityExecutionContributor); !ok || !sameParticipant(p, p) {
		return nil, coordinatorError()
	}
	checks, err := c.registry.selectContributors([]ContributorDescriptor{identifierAdmissionDescriptor(), {Owner: "capability/postgres", ContractID: "capability.issuance", Version: 1}})
	if err != nil {
		return nil, coordinatorError()
	}
	if p, ok := checks[0].contributor.(PrivacyExportAdmissionContributor); !ok || !sameParticipant(p, p) {
		return nil, coordinatorError()
	}
	if p, ok := checks[1].contributor.(privacyExportCapabilityIssuer); !ok || !sameParticipant(p, p) {
		return nil, coordinatorError()
	}
	var cipher *privacyExportFragmentCipher
	if config.WrappingKeyReference != "" || len(config.WrappingKeys) != 0 {
		cipher, err = newPrivacyExportFragmentCipher(config.WrappingKeyReference, config.WrappingKeys)
		if err != nil {
			return nil, coordinatorError()
		}
	}
	return &PrivacyExportUnitOfWork{coordinator: c, active: config.EvidenceKey, keys: keys, fragments: cipher, retention: config.RetentionPolicyVersion}, nil
}

func (PrivacyExportUnitOfWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PrivacyExportUnitOfWork(redacted)"))
}

func (PrivacyExportUnitOfWork) MarshalJSON() ([]byte, error) { return nil, coordinatorError() }

// Execute binds the original proof and verifies the native session around the
// request. The claim, journal, capability reservation/use, fragments, epoch,
// audit and receipt all share a single transaction. A proven rollback leaves
// no reservation to release, even when the denial preceded allocation and no
// export ID exists. A sent but unacknowledged commit is always Unknown.
func (o *PrivacyExportUnitOfWork) Execute(ctx context.Context, command identity.Command) (result identity.CommandResult, err error) {
	if o == nil || o.coordinator == nil || ctx == nil {
		return result, coordinatorError()
	}
	spec, ok := command.RequestPrivacyExport()
	if !ok || !validNativePrivacyCapabilityBinding(spec.Binding) {
		return result, invalidPlan()
	}
	c := o.coordinator
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	capability, err := c.preparePrivacyExportCapability(bounded, command)
	if err != nil {
		return result, err
	}
	q, err := prepareClaim(command, c.keys.retained[c.keys.current])
	if err != nil || !validClaim(q, c.keys) {
		return result, invalidPlan()
	}
	scope, err := privacyExportAuditScope(spec.Binding)
	if err != nil {
		return result, err
	}
	plan := CommandPlan{Contributors: slices.Clone(privacyExportEffectDescriptors[:]), Capability: &capability,
		Audits: []AuditPlan{{EventType: privacyExportRequestAuditAction, SchemaVersion: 1, BindingDigest: scope, RetentionPolicyVersion: o.retention,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}
	var owner [16]byte
	if _, err := rand.Read(owner[:]); err != nil || owner == ([16]byte{}) {
		return result, identity.UnavailableError{}
	}
	tx, err := c.pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return result, readFailure(bounded, err)
	}
	var work Work
	owned, commitStarted := false, false
	defer func() {
		panicked := recover() != nil
		invalidateWork(work)
		if commitStarted {
			if panicked {
				result, err = unknownPrivacyExport(spec.Binding)
			}
			return
		}
		cleanup, stop := context.WithTimeout(context.Background(), c.maximumDuration)
		defer stop()
		if tx.Rollback(cleanup) != nil {
			result, err = unknownPrivacyExport(spec.Binding)
			return
		}
		if owned {
			result = identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeNotCommitted}
			err = nil // The authoritative rollback is the result at this boundary.
		} else if panicked {
			result, err = identity.CommandResult{}, identity.UnavailableError{}
		}
	}()

	disposition, err := lockCommandClaim(bounded, tx, q, c.keys)
	if err != nil {
		return result, err
	}
	if disposition == claimConflict {
		return identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeConflict}, nil
	}
	owned = disposition == claimNew
	journal, err := reserveJournal(bounded, tx, q, disposition, owner, c.leaseDuration)
	if err != nil {
		return result, err
	}
	admitted, err := c.freezePlan(bounded, tx, spec.Binding, q, disposition, plan)
	if err != nil {
		return result, err
	}
	if !owned {
		// Atomic privacy execution never leaves a durable pending generation.
		// A foreign or corrupt partial history cannot grant takeover.
		if journal.disposition != journalTerminal || journal.result == nil {
			return unknownPrivacyExport(spec.Binding)
		}
		return o.observePrivacyExportInTx(bounded, tx, spec, *journal.result)
	}
	if journal.disposition != journalOwned || journal.previousGeneration != 0 {
		return result, invalidWork()
	}
	reservation := &reservationState{coordinator: c, request: q, plan: admitted, journal: journal, owner: owner}
	work, err = c.openDomainWork(bounded, tx, reservation, cancel)
	if err != nil {
		return result, err
	}
	if err := configureKernelWork(bounded, work); err != nil {
		return result, err
	}
	// Obtain authoritative directory/session and subject locks before the
	// capability row, preserving the native lifecycle/erasure lock order.
	if err := runPrivacyExportAdmission(bounded, work, spec, false); err != nil {
		return result, err
	}
	if _, err := allocatePrivacyExport(bounded, work, work.state.privacyAdmission.command); err != nil {
		return result, err
	}
	if err := c.reserveCapability(work.state.ctx, tx, q, admitted, journal, owner); err != nil {
		return result, err
	}
	if err := c.runCapabilityExecution(bounded, work, false); err != nil {
		return result, err
	}
	receipt, err := finishPrivacyExportSnapshot(bounded, work, o.active, o.fragments)
	if err != nil {
		return result, err
	}
	if err := stagePrivacyExportAudit(bounded, work); err != nil {
		return result, err
	}
	result = identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted,
		AuditEventID: work.state.audits.records[0].ID(), PrivacyExport: &receipt}
	if err := c.stageDomainCommit(work, result); err != nil {
		return identity.CommandResult{}, err
	}
	deadline, _ := work.state.ctx.Deadline()
	commitContext, stop := context.WithDeadline(bounded, deadline)
	defer stop()
	invalidateWork(work)
	commitStarted = true
	if err := tx.Commit(commitContext); err != nil {
		return unknownPrivacyExport(spec.Binding)
	}
	return result, nil
}

// Recover does not accept a scope alone as native current session evidence.
func (*PrivacyExportUnitOfWork) Recover(context.Context, identity.RecoveryQuery) (identity.CommandResult, error) {
	return identity.CommandResult{}, identity.ForbiddenError{}
}

// RecoverPrivacyExport observes the original exact intent on the primary,
// using its current session without proof verification, mutation or renewal.
// Absence after an ambiguous commit is not reported as durable rollback.
func (o *PrivacyExportUnitOfWork) RecoverPrivacyExport(ctx context.Context, intent identity.PrivacyExportRequestCommand) (identity.CommandResult, error) {
	if o == nil || o.coordinator == nil || ctx == nil || intent.Proof.Payload().ID != "" {
		return identity.CommandResult{}, invalidPlan()
	}
	if _, err := identity.PrivacyExportIntentDigest(intent); err != nil {
		return identity.CommandResult{}, invalidPlan()
	}
	intent.Projections = slices.Clone(intent.Projections)
	c := o.coordinator
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	tx, err := c.pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return unknownPrivacyExport(intent.Binding)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), c.maximumDuration)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	id, _ := base64.RawURLEncoding.DecodeString(string(intent.Binding.CommandID))
	observed, observationErr := readRecoveryObservation(bounded, tx, id)
	result, err := commandReceipt(creationRecoveryQuery(intent.Binding), observed, observationErr)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		return unknownPrivacyExport(intent.Binding)
	}
	return o.observePrivacyExportInTx(bounded, tx, intent, result)
}

func (o *PrivacyExportUnitOfWork) observePrivacyExportInTx(ctx context.Context, tx pgx.Tx, intent identity.PrivacyExportRequestCommand, result identity.CommandResult) (identity.CommandResult, error) {
	if result.Outcome != identity.CommitOutcomeCommitted {
		return unknownPrivacyExport(intent.Binding)
	}
	verified := false
	for _, key := range o.keys {
		snapshot, err := result.ValidatePrivacyExportRequest(intent, key)
		if err == nil && snapshot.Valid() {
			verified = true
			break
		}
	}
	if !verified {
		return unknownPrivacyExport(intent.Binding)
	}
	bounded, cancel := context.WithCancel(ctx)
	work := Work{state: &workState{tx: tx, ctx: bounded, cancel: cancel, binding: intent.Binding, generation: 1, registry: o.coordinator.registry.state}}
	defer invalidateWork(work)
	if err := configureKernelWork(bounded, work); err != nil {
		return unknownPrivacyExport(intent.Binding)
	}
	if err := checkPrivacyExportSession(bounded, work, intent, true); err != nil {
		return unknownPrivacyExport(intent.Binding)
	}
	fence, err := readLockedPrivacyUser(bounded, work, intent.Binding)
	if err != nil || fence.status != "active" || fence.disposition != "idle" || fence.authority != strconv.FormatUint(intent.ExpectedAuthorityVersion, 10) {
		return unknownPrivacyExport(intent.Binding)
	}
	return result, nil
}

func unknownPrivacyExport(b identity.CommandBinding) (identity.CommandResult, error) {
	return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}, identity.UnknownCommitError{CommandID: b.CommandID}
}

func matchesPrivacyExportCommit(w Work, result identity.CommandResult) bool {
	_, admitted := privacyExportAuditSnapshot(w)
	return admitted && result.PrivacyExport != nil && reflect.DeepEqual(*result.PrivacyExport, *w.state.privacyReceipt)
}

package postgres

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"github.com/faustbrian/go-audit"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// RecoverCommand authorizes current disclosure using QueryPolicy before
// attempting primary reconciliation. It exposes metadata only, never private
// replay fields. Missing/wrong-scope/denied requests retain QueryCommand's
// decision/read shape and perform no mutation. Live pending is observational.
// Expired creation, field-update and identifier-attachment recovery resolves
// only the exact frozen registry entries
// through RecoveryContributor, takes a new generation, and aborts only after
// all participants prove non-commit and a required failure audit is persisted
// in the same guarded transaction. Missing/unknown/conflicting evidence leaves
// pending; no success is reconstructed. Commit-attempt failure is Unknown.
// Identifier attachment additionally requires the typed capability release
// phase: only unanimous non-commit proof permits terminal release in the same
// transaction. It performs no command replay or network callbacks.
// Reset initiation additionally requires the typed risk release phase. Its
// release and aborted receipt commit only after unanimous retained noncommit
// proof; expiry alone never grants release. Other one-time profiles and
// recovery-deadline/operator alerting remain unfinished.
func (c *Coordinator) RecoverCommand(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (CommandRecord, error) {
	if c == nil || ctx == nil || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return CommandRecord{}, coordinatorError()
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	r, err := c.queryCommandReceipt(bounded, q, caller)
	if err == nil && r.Outcome == identity.CommitOutcomeInProgress {
		r, err = c.recoverCommandReceipt(bounded, q)
	}
	if r.Outcome == identity.CommitOutcomeUnknown {
		return CommandRecord{}, identity.UnknownCommitError{CommandID: q.CommandID}
	}
	return commandRecord(r), err
}

// RecoverFeatureCommand authorizes historical feature-receipt disclosure with
// the current QueryPolicy and reconciles pending commands through the same
// primary recovery owner as RecoverCommand. It returns the exact retained
// feature transition and audit metadata, never a user/profile payload, session,
// proof or credential. The receipt grants no current authority or permission
// to execute effects or reveal a credential.
//
// Missing, wrong-scope and denied queries perform the same bounded primary read
// and never reserve a command. Non-feature commands are forbidden before any
// reconciliation. Live leases remain observational; expired leases require the
// existing frozen recovery participants. Unknown commits retain their binding
// and return UnknownCommitError; terminal failures retain their classification.
// Earlier caller deadlines win. Concurrent calls share the primary journal's
// generation fence; returned receipts are independently owned values.
func (c *Coordinator) RecoverFeatureCommand(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if c == nil || ctx == nil || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return identity.CommandResult{}, coordinatorError()
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	r, err := c.queryCommandReceipt(bounded, q, caller)
	return c.reconcileFeatureReceipt(bounded, q, r, err, nil)
}

func (c *Coordinator) reconcileFeatureReceipt(ctx context.Context, q identity.RecoveryQuery, r identity.CommandResult, err error, check func(commandObservation) error) (identity.CommandResult, error) {
	if r.Feature == nil {
		if err != nil {
			return identity.CommandResult{}, err
		}
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	if err == nil && r.Outcome == identity.CommitOutcomeInProgress {
		observed := r
		r, err = c.recoverCommandReceiptChecked(ctx, q, check)
		if r.Outcome == identity.CommitOutcomeInvalid || r.Outcome == identity.CommitOutcomeUnknown {
			// A failed reconciliation cannot erase already observed history or
			// prove rollback. Preserve the exact feature branch even when primary
			// cleanup could retain only a binding and unknown classification.
			r = featureOutcome(observed.Binding, &observed.Feature.Operation, identity.CommitOutcomeUnknown, 0)
		}
	}
	if r.Outcome == identity.CommitOutcomeUnknown {
		return r, identity.UnknownCommitError{CommandID: q.CommandID}
	}
	return r, err
}

// Trusted storage seam behind the core service's current authorization and
// redaction; unlike public RecoverCommand it must not manufacture a caller.
func (c *Coordinator) recoverCommandReceipt(ctx context.Context, q identity.RecoveryQuery) (result identity.CommandResult, err error) {
	return c.recoverCommandReceiptChecked(ctx, q, nil)
}

// A native correlation check is pure owned decoding, never a caller callback.
// Recheck under both historical locks so a preliminary observation cannot
// authorize recovery of a different retained plan after waiting for ownership.
func (c *Coordinator) recoverCommandReceiptChecked(ctx context.Context, q identity.RecoveryQuery, check func(commandObservation) error) (result identity.CommandResult, err error) {
	if c == nil || ctx == nil || c.pool == nil || c.pool.Raw() == nil || c.registry == nil || c.maximumDuration <= 0 {
		return result, coordinatorError()
	}
	if _, e := identity.ParseCommandID(string(q.CommandID)); e != nil {
		return result, identity.InvalidInputError{Field: "command_id"}
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	tx, e := c.pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if e != nil {
		return result, readFailure(bounded, e)
	}
	closed := false
	defer func() {
		panicked := recover() != nil
		if !closed {
			cleanup, stop := context.WithTimeout(context.Background(), c.maximumDuration)
			defer stop()
			if tx.Rollback(cleanup) != nil && result.Binding.CommandID != "" {
				result = identity.CommandResult{Binding: result.Binding, Outcome: identity.CommitOutcomeUnknown}
				err = identity.UnavailableError{}
			}
		}
		if panicked {
			err = identity.UnavailableError{}
		}
	}()
	return c.recoverCommandInTransaction(bounded, tx, q, check, func(commit context.Context) error {
		closed = true
		return tx.Commit(commit)
	})
}

// A nil commit borrows the existing deletion Work's transaction. Both
// original locks then fail immediately rather than inverting lock order with
// an original writer waiting on a deletion-owned authority or projection lock.
// The caller must poison its Work on any inconclusive result or error.
func (c *Coordinator) recoverCommandInTransaction(bounded context.Context, tx pgx.Tx, q identity.RecoveryQuery,
	check func(commandObservation) error, commitTransaction func(context.Context) error) (identity.CommandResult, error) {
	return c.recoverCommandInTransactionForTOTPUnattached(bounded, tx, q, check, commitTransaction, nil)
}

func (c *Coordinator) recoverCommandInTransactionForTOTPUnattached(bounded context.Context, tx pgx.Tx, q identity.RecoveryQuery,
	check func(commandObservation) error, commitTransaction func(context.Context) error, proof *userAnonymizeTOTPUnattachedEnrollmentRecovery,
) (result identity.CommandResult, err error) {
	var work Work
	defer func() {
		invalidateWork(work)
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	claimLock := `SELECT command_id FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE`
	journalLock := `SELECT command_id FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3 FOR UPDATE`
	if commitTransaction == nil {
		claimLock += ` NOWAIT`
		journalLock += ` NOWAIT`
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(q.CommandID))
	var locked []byte
	// Historical lookup never inserts a claim or requires original secret input.
	e := tx.QueryRow(bounded, claimLock, id).Scan(&locked)
	if errors.Is(e, pgx.ErrNoRows) {
		return result, identity.ForbiddenError{}
	}
	if e != nil {
		return result, readFailure(bounded, e)
	}
	readObservation := readRecoveryObservation
	if proof != nil {
		readObservation = proof.observe
	}
	observed, e := readObservation(bounded, tx, id)
	if proof != nil && e != nil {
		return result, e
	}
	result, err = commandReceipt(q, observed, e)
	if result.Outcome != identity.CommitOutcomeInvalid && check != nil {
		if e := check(observed); e != nil {
			return identity.CommandResult{}, e
		}
	}
	if err != nil || result.Outcome != identity.CommitOutcomeInProgress {
		return result, err
	}
	// The claim lock precedes the scoped journal lock, also after a lock wait.
	e = tx.QueryRow(bounded, journalLock, id, string(q.TenantID), q.OperationID).Scan(&locked)
	if e != nil {
		return result, readFailure(bounded, e)
	}
	observed, e = readObservation(bounded, tx, id)
	if proof != nil && e != nil {
		return result, e
	}
	result, err = commandReceipt(q, observed, e)
	if result.Outcome != identity.CommitOutcomeInvalid && check != nil {
		if e := check(observed); e != nil {
			return identity.CommandResult{}, e
		}
	}
	if err != nil || result.Outcome != identity.CommitOutcomeInProgress {
		return result, err
	}
	if observed.until.After(observed.now) {
		return result, nil
	}
	if result.Feature == nil && q.OperationID != "identity.user.create" && q.OperationID != "identity.profile.update" && q.OperationID != "identity.user.update-admin" && q.OperationID != "identity.identifier.attach" && q.OperationID != "identity.account.link-token" && q.OperationID != "identity.account.unlink" && !statusOperation(q.OperationID) {
		return result, identity.UnavailableError{}
	}
	fingerprint := [32]byte(observed.fingerprint)
	var feature *identity.FeatureOperation
	if result.Feature != nil {
		feature = &result.Feature.Operation
	}
	plan, preparationOnly, e := observedCommandPlan(result.Binding, feature, observed)
	if e != nil {
		return result, e
	}
	proxyForwardPending := plan.Feature != nil && plan.Feature.Operation == OAuthProxyForwardOperation()
	if proxyForwardPending || preparationOnly && providerSigninPreparation(plan) {
		// No final attachment does not prove that an external provider code was
		// never exchanged. Keep the original state reservation and generation;
		// metadata recovery must not turn uncertainty into rollback or release.
		// A proxy attachment likewise proves no external compensation: a local
		// rollback must not release an already attempted provider callback.
		return result, nil
	}
	knownAccountLinkRefusal := false
	if preparationOnly && plan.AccountLinkState != nil {
		// OAuth exchange is external work, unlike entropy-only preparation.
		// An absent final attachment cannot prove the code was not exchanged.
		// Only the exact owner's authenticated retained refusal supplies definitive
		// negative evidence here. Other unattached exchanges keep pending custody.
		candidate, failure := c.registry.admitKernelPlanMode(result.Binding, fingerprint, plan, true)
		if failure != nil {
			return result, identity.UnavailableError{}
		}
		refusal, failure := retainedAccountLinkRefusal(bounded, tx, candidate)
		if failure != nil {
			return result, identity.UnavailableError{}
		}
		if refusal == (AccountLinkPreparationRefusal{}) {
			return result, nil
		}
		knownAccountLinkRefusal = true
	}
	var admitted *admittedKernelPlan
	if result.Feature != nil {
		admitted, e = c.registry.admitFeaturePlanMode(result.Binding, fingerprint, plan, preparationOnly)
	} else {
		admitted, e = c.registry.admitKernelPlanMode(result.Binding, fingerprint, plan, preparationOnly)
	}
	if e != nil {
		return result, identity.UnavailableError{}
	}
	if admitted.scimBulkDenial != 0 {
		// The native participant must prove the exact denial under its
		// original authority; generic missing-effect evidence cannot do it.
		return result, nil
	}
	if q.OperationID == "identity.account.link-token" && admitted.accountLink == nil {
		return result, identity.UnavailableError{}
	}
	if q.OperationID == "identity.account.unlink" && admitted.accountUnlink == nil {
		return result, identity.UnavailableError{}
	}
	if !preparationOnly && admitted.otp != nil && otpExecutionOwner(admitted) == nil {
		return result, identity.UnavailableError{}
	}
	// No expiry-based release: reservation-only owners cannot supply the complete
	// proof-bound consuming protocol, so their unresolved custody stays reserved.
	if !preparationOnly && admitted.captchaUse != nil && captchaExecutionParticipant(admitted) == nil {
		return result, identity.UnavailableError{}
	}
	// An old persistence-only registration remains readable, but cannot supply
	// evidence. No takeover or prefix callback occurs without the full phase set.
	for _, entry := range admitted.contributors {
		if preparationOnly && !knownAccountLinkRefusal {
			break
		}
		if knownAccountLinkRefusal && entry.descriptor != (ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1}) {
			continue
		}
		if _, ok := entry.contributor.(RecoveryContributor); !ok {
			return result, identity.UnavailableError{}
		}
		if entry.descriptor.Owner == "capability/postgres" && entry.descriptor.ContractID == "capability.one-use" {
			if _, ok := entry.contributor.(CapabilityReleaseContributor); !ok {
				return result, identity.UnavailableError{}
			}
		}
		if admitted.risk != nil && entry.descriptor.Owner == "identity/risk/postgres" {
			if _, ok := entry.contributor.(RiskReleaseContributor); !ok {
				return result, identity.UnavailableError{}
			}
		}
	}
	if q.OperationID == "identity.identifier.attach" && (admitted.capability == nil || admitted.lifecycle == nil || admitted.lifecycle.BeforeVersion != 0) {
		return result, identity.UnavailableError{}
	}
	if proof != nil {
		// Exact admission already protects the subject. Do not wait on a tenant
		// writer that may hold the tenant lock and be waiting for this subject.
		// The normal Work setup below can safely reacquire a lock we already hold.
		var tenantLocked bool
		if e = tx.QueryRow(bounded, `SELECT pg_try_advisory_xact_lock($1)`, kernelWorkTenantLockKey(result.Binding.TenantID)).Scan(&tenantLocked); e != nil {
			return result, readFailure(bounded, e)
		}
		if !tenantLocked {
			return result, identity.UnavailableError{}
		}
	}
	var owner [16]byte
	if _, e = rand.Read(owner[:]); e != nil || owner == ([16]byte{}) {
		return result, identity.UnavailableError{}
	}
	request := claimRequest{commandID: q.CommandID, tenant: q.TenantID, purpose: q.OperationID, safeFields: observed.scope}
	if result.Feature != nil {
		operation := result.Feature.Operation
		request.feature = &operation
	}
	journal, e := reserveJournal(bounded, tx, request, claimReplay, owner, c.leaseDuration)
	if e != nil {
		return result, e
	}
	if journal.disposition != journalOwned {
		return result, identity.UnavailableError{}
	}
	var now, until time.Time
	readStarted := time.Now()
	if e = tx.QueryRow(bounded, `SELECT clock_timestamp(),lease_until FROM identity.commands WHERE command_id=$1 AND tenant_id=$2 AND purpose=$3`, id, string(q.TenantID), q.OperationID).Scan(&now, &until); e != nil {
		return result, readFailure(bounded, e)
	}
	fence := journalWorkFence{generation: journal.generation, now: now, until: until, readStarted: readStarted}
	work, e = newWork(bounded, tx, result.Binding, request, fence)
	if e != nil {
		return result, e
	}
	work.state.registry = c.registry.state
	reservation := &reservationState{coordinator: c, request: request, plan: admitted, journal: journal, owner: owner}
	work.state.execution = &domainExecution{coordinator: c, reservation: reservation, ctx: bounded}
	if e = admitted.bindWork(work); e != nil {
		return result, e
	}
	if commitTransaction != nil || proof != nil {
		if e = configureKernelWork(bounded, work); e != nil {
			return result, e
		}
	}
	for _, entry := range admitted.contributors {
		if preparationOnly && !knownAccountLinkRefusal {
			break
		}
		// Under both historical locks, no attachment means no final issuance or
		// domain Begin was possible. Authenticated retained refusal additionally
		// proves the external result. Only original-state reservation evidence
		// remains to collect; the attached-output native recovery path is not run.
		if knownAccountLinkRefusal && entry.descriptor != (ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1}) {
			continue
		}
		if e = work.usable(); e != nil {
			return result, e
		}
		state := &recoveryWorkState{work: work, entry: entry, plan: admitted, active: true}
		status, failure := invokeRecovery(bounded, entry.contributor.(RecoveryContributor), RecoveryWork{state: state})
		state.active = false
		if failure != nil || work.state.rows != nil || work.usable() != nil {
			return result, identity.UnavailableError{}
		}
		if status != RecoveryNotCommitted {
			return result, identity.UnavailableError{}
		}
	}
	// All negative evidence was collected while old writers and tenant mutations
	// were excluded. For preparation-only MFA OTP and invitation send, final
	// attachment and all consuming/domain effects commit together: its absence under
	// these locks proves none began. The closed native public-client registration
	// likewise cannot create a client or consume its initial token before final
	// attachment. Takeover fenced any late generator. The
	// separately committed protected attempt charge remains; no participant is
	// released or a competing command's OTP/child touched.
	// Required failure evidence and the receipt close atomically.
	now, e = work.DatabaseTime(bounded)
	if e != nil {
		return result, e
	}
	var records []audit.Record
	terminalClass := "dependency-failure"
	if knownAccountLinkRefusal {
		terminalClass = "denied"
	}
	if admitted.feature != nil {
		records, e = featureMutationAudits(bounded, admitted, now, "dependency-failure")
	} else {
		if admitted.accountLink != nil {
			records, e = accountLinkMutationAudits(bounded, admitted, now, terminalClass)
		} else if admitted.accountUnlink != nil {
			records, e = accountUnlinkMutationAudits(bounded, admitted, now, terminalClass)
		} else {
			var record audit.Record
			record, e = kernelMutationAudit(bounded, result.Binding, admitted.lifecycle.BeforeVersion, now, "dependency-failure")
			records = []audit.Record{record}
		}
	}
	if e != nil {
		return result, e
	}
	if admitted.apiKeyVerification != nil {
		// Unanimous negative evidence proves Narrow did not commit. Only the
		// failed authentication attempt exists, not its possible update slot.
		if e = selectAPIKeyVerificationAudits(work, 1); e != nil {
			return result, e
		}
	}
	for i, record := range records {
		if e = work.StageAudit(admitted.audits[i].EventIndex, record); e != nil {
			return result, e
		}
	}
	if e = c.persistAuditPhase(work); e != nil {
		return result, identity.UnavailableError{}
	}
	if e = c.cleanupPreparedAccountLink(bounded, work); e != nil {
		return result, identity.UnavailableError{}
	}
	if e = c.cleanupFeatureTerminal(bounded, work); e != nil {
		return result, identity.UnavailableError{}
	}
	if !preparationOnly || knownAccountLinkRefusal {
		if e = c.releaseCapability(bounded, work, admitted, journal); e != nil {
			return result, identity.UnavailableError{}
		}
		if e = c.releaseRisk(bounded, work, admitted, journal); e != nil {
			return result, identity.UnavailableError{}
		}
		if e = c.releaseCaptcha(bounded, work, admitted, journal.previousGeneration, riskReleaseRecovery); e != nil {
			return result, identity.UnavailableError{}
		}
		if e = c.releaseOTP(bounded, work, admitted, journal.previousGeneration, riskReleaseRecovery); e != nil {
			return result, identity.UnavailableError{}
		}
	}
	// Contributor return values cannot erase a latched local/SQL failure.
	if e = work.usable(); e != nil {
		return result, e
	}
	aborted := featureOutcome(result.Binding, request.feature, identity.CommitOutcomeNotCommitted, 0)
	if e = c.terminalizeJournal(work.state.ctx, tx, request, journal, owner, aborted, terminalClass); e != nil {
		return result, e
	}
	if commitTransaction == nil {
		return aborted, nil
	}
	deadline, _ := work.state.ctx.Deadline()
	commit, stop := context.WithDeadline(bounded, deadline)
	defer stop()
	invalidateWork(work)
	if e = commitTransaction(commit); e != nil {
		return featureOutcome(result.Binding, request.feature, identity.CommitOutcomeUnknown, 0), readFailure(commit, e)
	}
	if knownAccountLinkRefusal {
		return aborted, identity.ForbiddenError{}
	}
	return aborted, identity.UnavailableError{}
}

func readRecoveryObservation(ctx context.Context, tx pgx.Tx, id []byte) (commandObservation, error) {
	var o commandObservation
	err := tx.QueryRow(ctx, `SELECT coalesce(c.tenant_id::text,''),coalesce(c.purpose,''),c.safe_fields,c.retired,j.state,j.lease_until,clock_timestamp(),j.result_version,j.terminal_class,j.result,j.command_plan,c.fingerprint,coalesce(c.fingerprint_key_version,0)
FROM identity.identity_command_id_claims c LEFT JOIN identity.commands j ON j.command_id=c.command_id AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose WHERE c.command_id=$1`, id).Scan(&o.tenant, &o.purpose, &o.scope, &o.retired, &o.state, &o.until, &o.now, &o.resultVersion, &o.class, &o.result, &o.plan, &o.fingerprint, &o.fingerprintKeyVersion)
	if err == nil {
		err = readObservedCounterPreparation(ctx, tx, id, &o)
	}
	return o, err
}

func invokeRecovery(ctx context.Context, p RecoveryContributor, w RecoveryWork) (status RecoveryStatus, err error) {
	if w.state != nil && w.state.plan != nil && w.state.plan.accountLinkState != nil && w.state.entry.descriptor == (ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1}) {
		if w.state.plan.capabilityInput(capabilityOriginalAccountLinkState) == nil {
			return RecoveryUnknown, invalidPlan()
		}
		for _, slot := range [...]capabilityInputSlot{capabilityOriginalAccountLinkState, capabilityPrimaryInput} {
			if w.state.plan.capabilityInput(slot) == nil {
				continue
			}
			owned := *w.state
			owned.capabilityInput = slot
			status, err := invokeRecoveryOne(ctx, p, RecoveryWork{state: &owned})
			owned.active = false
			if err != nil || status != RecoveryNotCommitted {
				return status, err
			}
		}
		return RecoveryNotCommitted, nil
	}
	return invokeRecoveryOne(ctx, p, w)
}

func invokeRecoveryOne(ctx context.Context, p RecoveryContributor, w RecoveryWork) (status RecoveryStatus, err error) {
	defer func() {
		if recover() != nil {
			status, err = RecoveryUnknown, identity.UnavailableError{}
		}
	}()
	return p.RecoverParticipant(ctx, w)
}

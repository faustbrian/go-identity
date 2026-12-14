package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult is a provisional original
// receipt, not output disposal or MFA acknowledgement. Held discloses no receipt.
// InProgress leaves the original unchanged. NotCommitted stages the existing
// audited terminal receipt; it becomes durable only when the caller commits.
type UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult struct {
	Held    bool
	Receipt identity.CommandResult
}

// Format withholds original identity and recovery state from diagnostics.
func (UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult(redacted)"))
}

var errUserAnonymizeTOTPUnattachedEnrollmentHeld = errors.New("TOTP unattached enrollment held")

// RecoverUserAnonymizeTOTPUnattachedEnrollment reconciles one known original
// native TOTP enrollment whose profile-4 generated output was retained before
// final attachment. The exact registered native owner authenticates the sealed
// original input, including method and original session attribution, without a
// session bearer, output restore or executable command. A shared enrollment
// declaration alone never permits this operation or generic OTP recovery.
//
// Call first in a finite borrowed primary transaction with no previous lookup
// locks, and use it serially. Claim, current exact MFA admission, journal and
// original input are locked in native order. Live leases remain InProgress;
// stale leases use the existing monotonically increasing journal recovery fence
// and mandatory failure audit before settling the exact original NotCommitted.
// Attached, factored, unavailable or mismatched history withholds settlement.
// A prior identical audited noncommit is authenticated again on retry.
//
// The caller commits NotCommitted or rolls back every error. A savepoint rolls
// back provisional recovery on failure, including failure-audit persistence.
// Original input, ciphertext, declaration and start/output generation provenance
// remain intact. No enrollment material is generated, no freshness is renewed,
// and no factor, acknowledgement or output-erasure authority is granted.
func (c *Coordinator) RecoverUserAnonymizeTOTPUnattachedEnrollment(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeConsumerSelection, owner RequestKeyPreparationContributor) (UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult, error) {
	var zero UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_unattached_enrollment_recovery"}
	if ctx == nil || nilQueryDependency(tx) || c == nil {
		return zero, invalid
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalid
	}
	if err := ctx.Err(); err != nil {
		return zero, readFailure(ctx, err)
	}
	matcher, native := owner.(totpEnrollmentCustodyMatcher)
	if _, err := identity.ParseCommandID(string(original)); err != nil || selection.ID != anonymizeFactorOwner ||
		c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) ||
		c.registry == nil || c.leaseDuration <= 0 || c.leaseDuration > time.Minute {
		return zero, invalid
	}
	feature := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: totpEnrollmentOutputOperation()}
	request := RequestKeyScope{TenantID: scope.TenantID, ActorID: identity.ActorID(scope.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: totpEnrollmentOutputPurpose}
	if c.validateRequestPreparation(request, feature, owner) != nil {
		return zero, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nested, err := tx.Begin(call)
	if err != nil || nilQueryDependency(nested) {
		return zero, readFailure(call, err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			_ = nested.Rollback(cleanup)
		}
	}()
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	proof := userAnonymizeTOTPUnattachedEnrollmentRecovery{coordinator: c, scope: scope, selection: selection, original: original, owner: owner, matcher: matcher}
	observed, err := proof.claim(call, nested, key)
	if err != nil {
		return zero, err
	}
	binding, err := c.totpUnattachedEnrollmentBinding(scope, original, observed)
	if err != nil {
		return zero, err
	}
	query := identity.RecoveryQuery{CommandID: original, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID,
		AnonymousFlowID: binding.AnonymousFlowID, LinkMode: binding.LinkMode}
	result, err := c.recoverCommandInTransactionForTOTPUnattached(call, nested, query, nil, nil, &proof)
	if errors.Is(err, errUserAnonymizeTOTPUnattachedEnrollmentHeld) || err == nil && result.Outcome == identity.CommitOutcomeInProgress {
		if rollbackErr := nested.Rollback(call); rollbackErr != nil {
			return zero, readFailure(call, rollbackErr)
		}
		closed = true
		if errors.Is(err, errUserAnonymizeTOTPUnattachedEnrollmentHeld) {
			return UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult{Held: true}, nil
		}
		return UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult{Receipt: result}, nil
	}
	if result.Outcome != identity.CommitOutcomeNotCommitted || err != nil && !errors.As(err, new(identity.UnavailableError)) {
		return zero, readFailure(call, err)
	}
	if err := nested.Commit(call); err != nil {
		return zero, readFailure(call, err)
	}
	closed = true
	return UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult{Receipt: result}, nil
}

type userAnonymizeTOTPUnattachedEnrollmentRecovery struct {
	coordinator *Coordinator
	scope       UserAnonymizeCascadeScope
	selection   UserAnonymizeConsumerSelection
	original    identity.CommandID
	owner       RequestKeyPreparationContributor
	matcher     totpEnrollmentCustodyMatcher
}

func (p *userAnonymizeTOTPUnattachedEnrollmentRecovery) claim(ctx context.Context, tx pgx.Tx, key []byte) (commandObservation, error) {
	var observed commandObservation
	err := tx.QueryRow(ctx, lockTOTPAbortedEnrollmentOutputClaimSQL, key).Scan(&observed.tenant, &observed.purpose,
		&observed.scope, &observed.retired, &observed.fingerprint, &observed.fingerprintKeyVersion)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return observed, identity.ConflictError{}
	}
	if err != nil || ctx.Err() != nil {
		return observed, readFailure(ctx, err)
	}
	return observed, nil
}

// Only this reader sets the private preparation proof. It reads actual primary
// state under the native locks; no synthesized attachment or receipt is used.
func (p *userAnonymizeTOTPUnattachedEnrollmentRecovery) observe(ctx context.Context, tx pgx.Tx, key []byte) (commandObservation, error) {
	var zero commandObservation
	if base64.RawURLEncoding.EncodeToString(key) != string(p.original) {
		return zero, identity.UnavailableError{}
	}
	observed, err := p.claim(ctx, tx, key)
	if err != nil {
		return zero, err
	}
	binding, err := p.coordinator.totpUnattachedEnrollmentBinding(p.scope, p.original, observed)
	if err != nil {
		return zero, err
	}
	admission, err := LockUserAnonymizeConsumerAdmission(ctx, tx, p.scope, p.selection)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		return zero, errUserAnonymizeTOTPUnattachedEnrollmentHeld
	}
	var started, current string
	var provenance *string
	var output, noFactor bool
	err = tx.QueryRow(ctx, lockTOTPUnattachedEnrollmentRecoverySQL, key, string(p.scope.TenantID)).Scan(
		&observed.state, &observed.until, &observed.now, &observed.resultVersion, &observed.class, &observed.result,
		&observed.plan, &observed.preparationProfile, &observed.declaration, &started, &provenance, &current, &output, &noFactor)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return zero, identity.ConflictError{}
	}
	if err != nil || ctx.Err() != nil {
		return zero, readFailure(ctx, err)
	}
	start, startErr := strconv.ParseUint(started, 10, 64)
	generation, generationErr := strconv.ParseUint(current, 10, 64)
	if observed.plan != nil || observed.preparationProfile == nil || *observed.preparationProfile != 4 || !noFactor ||
		startErr != nil || start == 0 || generationErr != nil || generation < start ||
		observed.state == nil || (*observed.state != "pending" && (*observed.state != "aborted" || observed.class == nil || *observed.class != "dependency-failure")) {
		return zero, identity.UnavailableError{}
	}
	if output {
		if provenance == nil || *provenance != started {
			return zero, identity.UnavailableError{}
		}
	} else {
		// Only this admitted cascade's completed disposal can explain the absent
		// generated output. Still authenticate the sealed original below.
		if *observed.state != "aborted" || provenance != nil {
			return zero, identity.UnavailableError{}
		}
		if err := requireMatchingTOTPUnattachedEnrollmentOutputDisposition(ctx, tx, p.scope, key); err != nil {
			return zero, err
		}
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.declaration)
	if err != nil || !validTOTPUnattachedEnrollmentPreparation(binding, plan) {
		return zero, identity.UnavailableError{}
	}
	var actor string
	var safe, digest, prepared, namespace, input []byte
	var version int64
	var inputPresent, erased bool
	err = tx.QueryRow(ctx, lockTOTPAbortedEnrollmentOutputMappingSQL, key, string(p.scope.TenantID), p.coordinator.requestKeys.Namespace).
		Scan(&actor, &safe, &digest, &version, &prepared, &namespace, &input, &inputPresent, &erased)
	defer clear(input)
	if err != nil || ctx.Err() != nil {
		return zero, readFailure(ctx, err)
	}
	inputBinding, err := p.coordinator.totpAbortedEnrollmentInputBinding(p.scope.TenantID, p.original, p.owner, actor, safe, digest, version, prepared, namespace)
	if err != nil || actor != string(binding.UserID) || !inputPresent || erased || len(input) < 1 || len(input) > maximumPreparationCiphertext {
		return zero, identity.UnavailableError{}
	}
	if err := matchTOTPAbortedEnrollmentCustody(ctx, p.matcher, inputBinding, input, binding); err != nil {
		return zero, err
	}
	observed.totpUnattachedAuthenticated = true
	return observed, nil
}

func (c *Coordinator) totpUnattachedEnrollmentBinding(scope UserAnonymizeCascadeScope, original identity.CommandID, o commandObservation) (identity.CommandBinding, error) {
	if o.retired || o.tenant != string(scope.TenantID) || o.purpose != totpEnrollmentOutputPurpose || len(o.fingerprint) != 32 ||
		o.fingerprintKeyVersion < 1 || o.fingerprintKeyVersion > math.MaxUint32 {
		return identity.CommandBinding{}, identity.UnavailableError{}
	}
	if key, retained := c.keys.retained[uint32(o.fingerprintKeyVersion)]; !retained || key == ([32]byte{}) {
		return identity.CommandBinding{}, identity.UnavailableError{}
	}
	binding, operation, err := decodeObservedScope(o.scope)
	if err != nil || operation == nil || *operation != totpEnrollmentOutputOperation() || binding.CommandID != original ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(scope.UserID) {
		return identity.CommandBinding{}, identity.UnavailableError{}
	}
	return binding, nil
}

func validTOTPUnattachedEnrollmentPreparation(binding identity.CommandBinding, plan CommandPlan) bool {
	if plan.Feature == nil || plan.Feature.Operation != totpEnrollmentOutputOperation() ||
		plan.Feature.Contributor != (ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) ||
		binding.ValidateFor(plan.Feature.Operation) != nil || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) ||
		plan.SubjectType != "factor" || plan.CommandCounters == nil || plan.Lifecycle == nil ||
		*plan.Lifecycle != (LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}) || len(plan.Audits) != 1 {
		return false
	}
	audit := plan.Audits[0]
	if audit != (AuditPlan{EventType: totpEnrollmentOutputPurpose, SchemaVersion: 1, Required: true, RequiredRecordCount: 1,
		MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: audit.BindingDigest}) {
		return false
	}
	native := CommandPlan{Contributors: plan.Contributors, Audits: plan.Audits, Lifecycle: plan.Lifecycle,
		CommandCounters: plan.CommandCounters, Feature: plan.Feature, SubjectType: plan.SubjectType, Digest: plan.Digest}
	return reflect.DeepEqual(plan, native)
}

// Unique native command attribution bounds the journal and factor probes. Only
// output presence is needed: recovery must never select the generated envelope.
const lockTOTPUnattachedEnrollmentRecoverySQL = `SELECT j.state,j.lease_until,clock_timestamp(),j.result_version,j.terminal_class,
 CASE WHEN octet_length(j.result)<=8388608 THEN j.result END,j.command_plan,j.preparation_profile,
 CASE WHEN octet_length(j.preparation_declaration)<=65536 THEN j.preparation_declaration END,
 j.preparation_started_generation::text,j.preparation_ciphertext_generation::text,j.generation::text,
 j.preparation_ciphertext IS NOT NULL,
 NOT EXISTS(SELECT 1 FROM identity_mfa.totp_factors f
 WHERE (f.tenant_id,f.created_purpose,f.created_command_id)=(j.tenant_id,j.purpose,j.command_id))
 FROM identity.commands j WHERE j.command_id=$1 AND j.tenant_id=$2 AND j.purpose='` + totpEnrollmentOutputPurpose + `' FOR UPDATE OF j`

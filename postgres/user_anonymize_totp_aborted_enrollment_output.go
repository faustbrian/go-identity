package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"math"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeTOTPAbortedEnrollmentOutputStatus describes only the supplied
// denied original's generated output, not factor revocation or MFA clearance.
type UserAnonymizeTOTPAbortedEnrollmentOutputStatus uint8

const (
	// UserAnonymizeTOTPAbortedEnrollmentOutputStaged is provisional until the
	// borrowing transaction commits, or verifies its identical committed marker.
	UserAnonymizeTOTPAbortedEnrollmentOutputStaged UserAnonymizeTOTPAbortedEnrollmentOutputStatus = iota + 1
	// UserAnonymizeTOTPAbortedEnrollmentOutputHeld leaves original custody intact.
	UserAnonymizeTOTPAbortedEnrollmentOutputHeld
)

// The registered native owner authenticates the exact original sealed input
// against its immutable configuration and the entire supplied command binding.
// False is not absence. The callback performs bounded local cryptography only,
// returns no plaintext and must not restore execution, perform I/O, generate
// material, mutate state or retain the borrowed input.
type totpEnrollmentCustodyMatcher interface {
	MatchTOTPEnrollmentCustody(context.Context, RequestKeyPreparationBinding, []byte, identity.CommandBinding) (bool, error)
}

// StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure clears generated output
// of one known original native TOTP enrollment with an attached, audited denied
// receipt. The registered native preparation owner must implement the private
// matcher contract above. TOTP and OTP share a declaration; method attribution
// therefore requires authenticating the retained sealed original input. This
// method never reads generated ciphertext, seed or recovery material and never
// needs the original session bearer or an executable enrollment command.
//
// Install both UserAnonymizeTOTPAbortedEnrollmentOutputMigrationSource phases
// before use. Call first in a bounded primary transaction, with no prior lookup
// locks, and use that transaction serially. Commit only on Staged; roll back on
// error. After uncertain commit, retry with identical scope, original and owner.
// Holds cause no change. Success, pending/unknown, unattached and other negative
// histories are rejected, not reported absent. Claim, declaration, original
// generation, input, receipt and audit remain intact; no acknowledgement or
// eviction occurs. Discovery and MFA-consumer composition remain caller-owned.
func (c *Coordinator) StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizeTOTPEnrollmentOutputSelection, owner RequestKeyPreparationContributor) (UserAnonymizeTOTPAbortedEnrollmentOutputStatus, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_totp_aborted_enrollment_output"}
	if ctx == nil || nilQueryDependency(tx) || c == nil {
		return 0, invalid
	}
	if err := ctx.Err(); err != nil {
		return 0, readFailure(ctx, err)
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, invalid
	}
	_, originalErr := identity.ParseCommandID(string(original))
	matcher, native := owner.(totpEnrollmentCustodyMatcher)
	if originalErr != nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) {
		return 0, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nested, err := tx.Begin(call)
	if err != nil || nilQueryDependency(nested) {
		return 0, readFailure(call, err)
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
	var observed commandObservation
	// Match the native owner's claim -> subject -> scoped journal lock order.
	err = nested.QueryRow(call, lockTOTPAbortedEnrollmentOutputClaimSQL, key).Scan(&observed.tenant, &observed.purpose,
		&observed.scope, &observed.retired, &observed.fingerprint, &observed.fingerprintKeyVersion)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if observed.retired || observed.tenant != string(scope.TenantID) || observed.purpose != totpEnrollmentOutputPurpose {
		return 0, identity.ConflictError{}
	}
	admission, err := LockUserAnonymizeConsumerAdmission(call, nested, scope, UserAnonymizeConsumerSelection{
		ID: anonymizeFactorOwner, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return 0, err
	}
	if admission.Held {
		if err := nested.Rollback(call); err != nil {
			return 0, readFailure(call, err)
		}
		closed = true
		return UserAnonymizeTOTPAbortedEnrollmentOutputHeld, nil
	}
	if err := requireTOTPAbortedEnrollmentOutputStorage(call, nested); err != nil {
		return 0, err
	}
	var output, terminal, noFactor bool
	var started, provenance, erasedCascade, erasedGeneration, current *string
	err = nested.QueryRow(call, lockTOTPAbortedEnrollmentOutputJournalSQL, key, string(scope.TenantID)).Scan(
		&observed.state, &observed.until, &observed.now, &observed.resultVersion, &observed.class, &observed.result,
		&observed.plan, &observed.preparationProfile, &observed.declaration, &started, &provenance, &output,
		&erasedCascade, &erasedGeneration, &terminal, &noFactor, &current)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	binding, err := c.validateTOTPAbortedEnrollmentOutput(scope, original, observed)
	if err != nil {
		return 0, err
	}
	if !terminal || !noFactor || started == nil || current == nil {
		return 0, identity.ConflictError{}
	}
	start, startErr := strconv.ParseUint(*started, 10, 64)
	generation, generationErr := strconv.ParseUint(*current, 10, 64)
	if startErr != nil || start == 0 || generationErr != nil || generation < start {
		return 0, identity.ConflictError{}
	}
	var actor string
	var safe, digest, prepared, namespace, input []byte
	var version int64
	var inputPresent, erased bool
	err = nested.QueryRow(call, lockTOTPAbortedEnrollmentOutputMappingSQL, key, string(scope.TenantID), c.requestKeys.Namespace).
		Scan(&actor, &safe, &digest, &version, &prepared, &namespace, &input, &inputPresent, &erased)
	defer clear(input)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	inputBinding, err := c.totpAbortedEnrollmentInputBinding(scope.TenantID, original, owner, actor, safe, digest, version, prepared, namespace)
	if err != nil {
		return 0, err
	}
	if actor != string(binding.UserID) || !inputPresent || erased || len(input) < 1 || len(input) > maximumPreparationCiphertext {
		return 0, identity.ConflictError{}
	}
	if err := matchTOTPAbortedEnrollmentCustody(call, matcher, inputBinding, input, binding); err != nil {
		return 0, err
	}
	markerGeneration := strconv.FormatUint(scope.Generation, 10)
	if erasedCascade != nil || erasedGeneration != nil {
		if output || provenance != nil || erasedCascade == nil || *erasedCascade != string(scope.CascadeID) || erasedGeneration == nil || *erasedGeneration != markerGeneration {
			return 0, identity.ConflictError{}
		}
	} else {
		if !output || provenance == nil || *provenance != *started {
			return 0, identity.ConflictError{}
		}
		tag, err := nested.Exec(call, eraseTOTPAbortedEnrollmentOutputSQL, key, string(scope.TenantID), string(scope.CascadeID), markerGeneration)
		if err != nil || call.Err() != nil {
			return 0, readFailure(call, err)
		}
		if tag.RowsAffected() != 1 {
			return 0, identity.ConflictError{}
		}
	}
	if err := nested.Commit(call); err != nil {
		return 0, readFailure(call, err)
	}
	closed = true
	return UserAnonymizeTOTPAbortedEnrollmentOutputStaged, nil
}

func (c *Coordinator) validateTOTPAbortedEnrollmentOutput(scope UserAnonymizeCascadeScope, original identity.CommandID, o commandObservation) (identity.CommandBinding, error) {
	invalid := identity.ConflictError{}
	if c == nil || o.retired || o.tenant != string(scope.TenantID) || o.purpose != totpEnrollmentOutputPurpose ||
		o.fingerprintKeyVersion < 1 || o.fingerprintKeyVersion > math.MaxUint32 || len(o.fingerprint) != 32 ||
		o.state == nil || *o.state != "aborted" || o.class == nil || *o.class != "denied" ||
		o.preparationProfile == nil || *o.preparationProfile != 4 || len(o.plan) == 0 || !bytes.Equal(o.plan, o.declaration) {
		return identity.CommandBinding{}, invalid
	}
	if key, retained := c.keys.retained[uint32(o.fingerprintKeyVersion)]; !retained || key == ([32]byte{}) {
		return identity.CommandBinding{}, identity.UnavailableError{}
	}
	binding, operation, err := decodeObservedScope(o.scope)
	if err != nil || operation == nil || *operation != totpEnrollmentOutputOperation() || binding.CommandID != original ||
		binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) {
		return identity.CommandBinding{}, invalid
	}
	plan, err := decodeFeaturePlan(binding, [32]byte(o.fingerprint), o.plan)
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || plan.Feature == nil || plan.Feature.Contributor != owner || plan.Feature.Operation != *operation ||
		plan.SubjectType != "factor" || plan.CommandCounters == nil || plan.Lifecycle == nil ||
		*plan.Lifecycle != (LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}) || len(plan.Audits) != 1 {
		return identity.CommandBinding{}, invalid
	}
	audit := plan.Audits[0]
	if audit != (AuditPlan{EventType: totpEnrollmentOutputPurpose, SchemaVersion: 1, Required: true, RequiredRecordCount: 1,
		MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: audit.BindingDigest}) {
		return identity.CommandBinding{}, invalid
	}
	native := CommandPlan{Contributors: plan.Contributors, Audits: plan.Audits, Lifecycle: plan.Lifecycle,
		CommandCounters: plan.CommandCounters, Feature: plan.Feature, SubjectType: plan.SubjectType, Digest: plan.Digest}
	if !reflect.DeepEqual(plan, native) {
		return identity.CommandBinding{}, invalid
	}
	b := binding
	query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID,
		ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID, AnonymousFlowID: b.AnonymousFlowID, LinkMode: b.LinkMode}
	receipt, receiptErr := commandReceipt(query, o, nil)
	if !errors.As(receiptErr, new(identity.ForbiddenError)) || receipt.Outcome != identity.CommitOutcomeNotCommitted ||
		receipt.Binding != b || receipt.Feature == nil || receipt.Feature.Operation != *operation {
		return identity.CommandBinding{}, invalid
	}
	return binding, nil
}

func (c *Coordinator) totpAbortedEnrollmentInputBinding(tenant identity.TenantID, original identity.CommandID, owner RequestKeyPreparationContributor, actor string, safe, digest []byte, version int64, prepared, namespace []byte) (RequestKeyPreparationBinding, error) {
	var zero RequestKeyPreparationBinding
	feature := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: totpEnrollmentOutputOperation()}
	scope := RequestKeyScope{TenantID: tenant, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: totpEnrollmentOutputPurpose}
	if !validRequestKeyScope(scope) || c.validateRequestPreparation(scope, feature, owner) != nil {
		return zero, invalidRequestKey()
	}
	wantPreparation, wantNamespace := requestPreparationIdentity(feature), c.requestNamespaceIdentity()
	if version < 1 || version > math.MaxUint32 || len(digest) != 32 || !hmac.Equal(prepared, wantPreparation[:]) || !hmac.Equal(namespace, wantNamespace[:]) {
		return zero, identity.UnavailableError{}
	}
	if key, retained := c.keys.retained[uint32(version)]; !retained || key == ([32]byte{}) {
		return zero, identity.UnavailableError{}
	}
	policy, err := preparationRequestPolicy(scope, safe)
	if err != nil {
		return zero, err
	}
	return RequestKeyPreparationBinding{Namespace: c.requestKeys.Namespace, Scope: scope,
		Admission: RequestKeyAdmission{CommandID: original, FingerprintKeyVersion: uint32(version)},
		Feature:   feature, PolicyVersion: policy, IntentDigest: [32]byte(digest)}, nil
}

func matchTOTPAbortedEnrollmentCustody(ctx context.Context, owner totpEnrollmentCustodyMatcher, binding RequestKeyPreparationBinding, input []byte, original identity.CommandBinding) (err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	matched, err := owner.MatchTOTPEnrollmentCustody(ctx, binding, input, original)
	if err != nil || ctx.Err() != nil {
		return readFailure(ctx, nil)
	}
	if !matched {
		return identity.ConflictError{}
	}
	return nil
}

const lockTOTPAbortedEnrollmentOutputClaimSQL = `SELECT coalesce(tenant_id::text,''),coalesce(purpose,''),
 CASE WHEN octet_length(safe_fields)<=65536 THEN safe_fields END,retired,fingerprint,coalesce(fingerprint_key_version,0)
 FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE`

const lockTOTPAbortedEnrollmentOutputJournalSQL = `SELECT j.state,j.lease_until,clock_timestamp(),j.result_version,j.terminal_class,
 CASE WHEN octet_length(j.result)<=8388608 THEN j.result END,j.command_plan,j.preparation_profile,
 CASE WHEN octet_length(j.preparation_declaration)<=65536 THEN j.preparation_declaration END,
 j.preparation_started_generation::text,j.preparation_ciphertext_generation::text,j.preparation_ciphertext IS NOT NULL,
 j.totp_aborted_enrollment_output_erased_cascade_id,j.totp_aborted_enrollment_output_erased_generation::text,
 j.terminal_at IS NOT NULL,
 NOT EXISTS (SELECT 1 FROM identity_mfa.totp_factors f
  WHERE (f.tenant_id,f.created_purpose,f.created_command_id)=(j.tenant_id,j.purpose,j.command_id)),j.generation::text
 FROM identity.commands j WHERE j.command_id=$1 AND j.tenant_id=$2 AND j.purpose='` + totpEnrollmentOutputPurpose + `' FOR UPDATE OF j`

const eraseTOTPAbortedEnrollmentOutputSQL = `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL,
 totp_aborted_enrollment_output_erased_cascade_id=$3,totp_aborted_enrollment_output_erased_generation=$4::text::numeric
 WHERE command_id=$1 AND tenant_id=$2 AND purpose='` + totpEnrollmentOutputPurpose + `'
 AND state='aborted' AND terminal_class='denied' AND command_plan=preparation_declaration AND preparation_profile=4
 AND preparation_ciphertext IS NOT NULL AND totp_aborted_enrollment_output_erased_cascade_id IS NULL`

const lockTOTPAbortedEnrollmentOutputMappingSQL = `SELECT m.actor_id,m.safe_fields,m.fingerprint,m.fingerprint_key_version,
 m.request_preparation_identity,n.key_identity,
 CASE WHEN octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END,
 m.request_preparation_ciphertext IS NOT NULL,to_jsonb(m)->>'request_preparation_erased_by' IS NOT NULL
 FROM identity.request_key_mappings m JOIN identity.request_key_namespaces n USING(namespace)
 WHERE m.command_id=$1 AND m.tenant_id=$2 AND m.namespace=$3
 AND m.actor_kind='user' AND m.method='POST' AND m.route_id='` + totpEnrollmentOutputPurpose + `'
 FOR UPDATE OF m FOR SHARE OF n`

const readErasedTOTPAbortedEnrollmentOutputSQL = `SELECT to_jsonb(c)->>'totp_aborted_enrollment_output_erased_cascade_id',
 to_jsonb(c)->>'totp_aborted_enrollment_output_erased_generation'
 FROM identity.commands c WHERE tenant_id=$1 AND purpose='` + totpEnrollmentOutputPurpose + `' AND command_id=$2
 AND c.state='aborted' AND c.terminal_class='denied'`

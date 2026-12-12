package postgres

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"math"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	scimStandalonePreparationSubject = "scim_connection_deletion_standalone_preparation"
	scimStandalonePreparationEvent   = "scim.connection_deletion_standalone_preparation.disposed.v1"
	scimStandalonePreparationField   = "connection-deletion.original-patch-command"
	scimStandalonePatchRoute         = "identity.scim.user-patch"
)

// SCIMStandalonePreparationDispositionOperation identifies the native audit
// and lifecycle command for disposing a single retired preparation.
func SCIMStandalonePreparationDispositionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: scimStandalonePreparationDispositionOperationID,
		SchemaID: "scim-connection-delete-standalone-preparation-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
}

// SCIMStandalonePreparationDispositionDescriptor identifies the native owner
// allowed to inspect and erase this exact preparation during protected Work.
func SCIMStandalonePreparationDispositionDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-standalone-preparation-disposition", Version: 1}
}

type scimStandalonePreparation struct {
	original    identity.CommandID
	disposition identity.CommandID
	unstarted   bool
	erased      bool
}

// ReadSCIMStandalonePatchPreparation locks the mapping of an exact terminal
// standalone PATCH for the enlisted SCIM deletion participant. The owner must
// establish and hold its disabled connection, matching retention prerequisites
// and current clear hold before this call. Derive keys from that exact source,
// not from the caller. Returned ciphertext is owned and must be authenticated
// with the complete binding and then cleared. Neither input nor binding is an
// execution capability; this call must never feed the original protocol path.
func (w Work) ReadSCIMStandalonePatchPreparation(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, original identity.CommandID, keys RequestKeyConfig, actor identity.ActorID,
) (RequestKeyPreparationBinding, string, []byte, error) {
	var zero RequestKeyPreparationBinding
	current, err := w.requireSCIMStandalonePreparation(ctx, owner, command, original, true)
	if err != nil {
		return zero, "", nil, err
	}
	bound, wire, err := w.lockSCIMStandalonePatchPreparation(ctx, current, original, keys, actor)
	if err != nil {
		return zero, "", nil, err
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(original))
	binding, err := w.readSCIMStandalonePatchTerminal(ctx, raw, bound)
	if err != nil {
		clear(wire)
		return zero, "", nil, err
	}
	bound.PolicyVersion = binding.PolicyVersion
	w.state.scimStandalonePreparation = &scimStandalonePreparation{original: original, disposition: current.CommandID}
	return bound, binding.RecordID, wire, nil
}

func (w Work) lockSCIMStandalonePatchPreparation(ctx context.Context, current identity.CommandBinding,
	original identity.CommandID, keys RequestKeyConfig, actor identity.ActorID,
) (RequestKeyPreparationBinding, []byte, error) {
	var zero RequestKeyPreparationBinding
	scope := RequestKeyScope{TenantID: current.TenantID, ActorID: actor, ActorKind: authorization.SubjectServiceAccount, Method: "PATCH", RouteID: scimStandalonePatchRoute}
	if w.state.scimStandalonePreparation != nil || !validRequestKeyScope(scope) || !validRequestKeyConfig(keys) || !standaloneSCIMPatchNamespace(keys.Namespace) {
		return zero, nil, w.fail(ctx, identity.ForbiddenError{})
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(original))
	return w.readSCIMStandalonePatchMapping(ctx, scope, raw, original, keys, standaloneSCIMPatchRegistration())
}

// EraseSCIMStandalonePatchPreparation permits only the mapping previously
// read and locked in this exact Apply invocation. The SCIM owner must first
// authenticate its returned ciphertext. Unless the command commits, the
// ciphertext and the disposition are both rolled back.
func (w Work) EraseSCIMStandalonePatchPreparation(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, original identity.CommandID,
) error {
	current, err := w.requireSCIMStandalonePreparation(ctx, owner, command, original, true)
	if err != nil {
		return err
	}
	state := w.state.scimStandalonePreparation
	if state == nil || state.original != original || state.disposition != current.CommandID || state.erased {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(original))
	marker, _ := base64.RawURLEncoding.DecodeString(string(current.CommandID))
	if state.unstarted {
		// The authoritative claim key, not the earlier absence observation,
		// decides whether this original may ever execute. Both writes use Work.
		n, err := w.Exec(ctx, retireSCIMStandaloneUnstartedPreparationSQL, raw, marker)
		if err != nil {
			return err
		}
		if n != 1 {
			return w.fail(ctx, identity.ConflictError{})
		}
	}
	n, err := w.Exec(ctx, eraseSCIMStandalonePatchMappingSQL, raw, marker, string(current.TenantID))
	if err != nil {
		return err
	}
	if n != 1 {
		return w.fail(ctx, identity.ConflictError{})
	}
	state.erased = true
	return nil
}

// RequireSCIMStandalonePatchPreparationErased confirms that the same protected
// Work completed its one-way write before the native participant returns from
// its commit check. It does not admit historical read or replay authority.
func (w Work) RequireSCIMStandalonePatchPreparationErased(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, original identity.CommandID,
) error {
	current, err := w.requireSCIMStandalonePreparation(ctx, owner, command, original, false)
	if err != nil {
		return err
	}
	state := w.state.scimStandalonePreparation
	if !w.state.featureCommitting || state == nil || state.original != original || state.disposition != current.CommandID || !state.erased {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}

func (w Work) requireSCIMStandalonePreparation(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, original identity.CommandID, applying bool,
) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	var err error
	if applying {
		err = w.RequireFeatureCommand(ctx, owner, command)
	} else {
		err = w.RequireFeatureExecutionCommand(ctx, owner, command)
	}
	if err != nil {
		return zero, err
	}
	b, feature, transition, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	op := SCIMStandalonePreparationDispositionOperation()
	if err != nil || !ok || spec.Binding != b || spec.Operation != op ||
		feature != (FeatureRegistration{Contributor: SCIMStandalonePreparationDispositionDescriptor(), Operation: op}) ||
		transition != (LifecyclePlan{EventType: scimStandalonePreparationEvent, AfterVersion: 1}) ||
		w.state.subjectType != scimStandalonePreparationSubject || b.ActorKind != authorization.SubjectUser || b.UserID == "" ||
		b.ActorID != identity.ActorID(b.UserID) || original == b.CommandID || !matchesSCIMDeletionBulkCommandID(spec.Fields, scimStandalonePreparationField, original) {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	return b, nil
}

func standaloneSCIMPatchNamespace(s string) bool {
	const prefix, suffix = "scim-", "-managed-patch-v1"
	if len(s) != len(prefix)+43+len(suffix) || !strings.HasPrefix(s, prefix) || !strings.HasSuffix(s, suffix) {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(s[len(prefix) : len(s)-len(suffix)])
	return err == nil
}

func standaloneSCIMPatchRegistration() FeatureRegistration {
	return FeatureRegistration{Contributor: scimUserCreationDescriptor(), Operation: identity.FeatureOperation{
		Owner: "scim", OperationID: scimStandalonePatchRoute, SchemaID: scimStandalonePatchRoute + ".native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged,
	}}
}

// Bound before materializing the ciphertext to Work's result budget; the SCIM
// codec enforces its own narrower original-preparation limit before opening it.
const readSCIMStandalonePatchMappingSQL = `SELECT r.fingerprint,r.fingerprint_key_version,r.request_preparation_identity,n.key_identity,
 CASE WHEN octet_length(r.request_preparation_ciphertext) BETWEEN 1 AND 262144 THEN r.request_preparation_ciphertext END
 FROM identity.request_key_mappings r JOIN identity.request_key_namespaces n USING(namespace)
 WHERE r.command_id=$1 AND r.namespace=$2 AND r.tenant_id=$3 AND r.actor_id=$4 AND r.actor_kind='service-account'
 AND r.method='PATCH' AND r.route_id='identity.scim.user-patch' AND r.request_preparation_erased_by IS NULL FOR UPDATE OF r`

const eraseSCIMStandalonePatchMappingSQL = `UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$2
 WHERE command_id=$1 AND tenant_id=$3 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`

func (w Work) readSCIMStandalonePatchMapping(ctx context.Context, scope RequestKeyScope, raw []byte,
	original identity.CommandID, keys RequestKeyConfig, registration FeatureRegistration,
) (RequestKeyPreparationBinding, []byte, error) {
	var zero RequestKeyPreparationBinding
	rows, err := w.Query(ctx, readSCIMStandalonePatchMappingSQL, raw, keys.Namespace, string(scope.TenantID), string(scope.ActorID))
	if err != nil {
		return zero, nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return zero, nil, err
		}
		return zero, nil, w.fail(ctx, identity.ForbiddenError{})
	}
	var digest, owner, namespace, wire []byte
	var version int64
	if err := rows.Scan(&digest, &version, &owner, &namespace, &wire); err != nil || rows.Next() || rows.Err() != nil {
		clear(wire)
		return zero, nil, w.fail(ctx, identity.UnavailableError{})
	}
	lookup := keys.lookupKey()
	expectedNamespace := requestNamespaceIdentity(keys.Namespace, lookup)
	clear(lookup[:])
	expectedOwner := requestPreparationIdentity(registration)
	if version < 1 || version > math.MaxUint32 || len(digest) != 32 || len(wire) == 0 || !hmac.Equal(owner, expectedOwner[:]) || !hmac.Equal(namespace, expectedNamespace[:]) {
		clear(wire)
		return zero, nil, w.fail(ctx, identity.ForbiddenError{})
	}
	return RequestKeyPreparationBinding{Namespace: keys.Namespace, Scope: scope, Feature: registration,
		Admission: RequestKeyAdmission{CommandID: original, FingerprintKeyVersion: uint32(version)}, IntentDigest: [32]byte(digest)}, wire, nil
}

func (w Work) readSCIMStandalonePatchTerminal(ctx context.Context, raw []byte, prepared RequestKeyPreparationBinding) (identity.CommandBinding, error) {
	binding, _, err := w.readSCIMStandalonePatchDispositionOrigin(ctx, raw, prepared, false)
	return binding, err
}

func (w Work) readSCIMStandalonePatchDispositionOrigin(ctx context.Context, raw []byte, prepared RequestKeyPreparationBinding, allowPrecondition bool) (identity.CommandBinding, bool, error) {
	var zero identity.CommandBinding
	rows, err := w.Query(ctx, retainedCommandObservationSQL, raw)
	if err != nil {
		return zero, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return zero, false, err
		}
		return zero, false, w.fail(ctx, identity.ForbiddenError{})
	}
	var observed commandObservation
	defer func() {
		clear(observed.scope)
		clear(observed.plan)
		clear(observed.result)
		clear(observed.fingerprint)
	}()
	if err := observed.scan(rows.Scan); err != nil || rows.Next() || rows.Err() != nil {
		return zero, false, w.fail(ctx, identity.UnavailableError{})
	}
	b, op, err := decodeObservedScope(observed.scope)
	original := prepared.Admission.CommandID
	if err != nil || op == nil || *op != prepared.Feature.Operation || b.CommandID != original || b.TenantID != prepared.Scope.TenantID ||
		b.ActorID != prepared.Scope.ActorID || b.ActorKind != prepared.Scope.ActorKind || b.CorrelationID != string(original) ||
		!queryScopeText(b.RecordID) || observed.state == nil || (*observed.state != "committed" && !(allowPrecondition && *observed.state == "aborted")) {
		return zero, false, w.fail(ctx, identity.ForbiddenError{})
	}
	plan, preparationOnly, err := observedCommandPlan(b, op, observed)
	if err != nil || preparationOnly || plan.Feature == nil || *plan.Feature != prepared.Feature || plan.SubjectType != "scim_user" || plan.Lifecycle == nil {
		return zero, false, w.fail(ctx, identity.ForbiddenError{})
	}
	query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind,
		UserID: b.UserID, OperationID: b.OperationID, RecordID: b.RecordID}
	result, err := commandReceipt(query, observed, nil)
	if !allowsSCIMStandaloneRetirementTerminal(*observed.state, result.Outcome, err, allowPrecondition) {
		return zero, false, w.fail(ctx, identity.ForbiddenError{})
	}
	return b, *observed.state == "aborted", nil
}

func allowsSCIMStandaloneRetirementTerminal(state string, outcome identity.CommitOutcome, receiptErr error, allowPrecondition bool) bool {
	if state == "committed" {
		return outcome == identity.CommitOutcomeCommitted && receiptErr == nil
	}
	var typed TypedFeatureFailureError
	return allowPrecondition && state == "aborted" && outcome == identity.CommitOutcomeNotCommitted &&
		errors.As(receiptErr, &typed) && typed.Code == FeatureFailurePrecondition
}

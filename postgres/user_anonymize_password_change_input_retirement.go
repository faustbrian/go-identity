package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePasswordChangeUnclaimedInputRetirement is a provisional exact
// original-input disposition, never a consumer acknowledgement or receipt.
type UserAnonymizePasswordChangeUnclaimedInputRetirement uint8

const (
	// UserAnonymizePasswordChangeUnclaimedInputRetirementStaged means permanent
	// original-command refusal and input erasure were staged, or the identical
	// immutable retirement from this same admission was verified.
	UserAnonymizePasswordChangeUnclaimedInputRetirementStaged UserAnonymizePasswordChangeUnclaimedInputRetirement = iota + 1
	// UserAnonymizePasswordChangeUnclaimedInputRetirementOther means native
	// authentication proved another subject. No new state remains.
	UserAnonymizePasswordChangeUnclaimedInputRetirementOther
	// UserAnonymizePasswordChangeUnclaimedInputRetirementHeld means the current
	// legal hold prevented all input/codec inspection. No new state remains.
	UserAnonymizePasswordChangeUnclaimedInputRetirementHeld
)

// Format withholds original-input disposition state from diagnostics.
func (UserAnonymizePasswordChangeUnclaimedInputRetirement) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizePasswordChangeUnclaimedInputRetirement(redacted)"))
}

// The registered native Password owner authenticates the complete original
// preparation binding and immutable configuration before comparing subjects.
// False without error proves another valid subject; missing, malformed or
// unauthenticated custody must fail. This pure bounded codec callback must not
// perform I/O, generate material, mutate state or retain the borrowed input.
type passwordChangeUnclaimedInputSubjectMatcher interface {
	MatchPasswordChangeRequestKeySubject(context.Context, RequestKeyPreparationBinding, []byte, identity.UserID) (bool, error)
}

// StageUserAnonymizePasswordChangeUnclaimedInputRetirement permanently refuses
// and erases one exact native keyed password-change input that has never been
// claimed for execution. Install both retirement migration phases first. The
// exact registered Password owner must implement the private matcher contract
// above. The existing committed-change eraser and observer are unchanged.
//
// Invoke this as the first root/original-locking operation in a finite primary
// transaction, with no locks carried from prior observation. A savepoint first
// arbitrates the existing global command-ID PK, matching execution's claim-
// before-root order, then locks current admission/root and the exact mapping.
// Held, Other and errors roll back the savepoint and its speculative claim.
// Staged retains all effects and locks until the caller commits or rolls back
// the outer transaction. Roll back the outer transaction on any error, including
// uncertain savepoint closure. Retry an uncertain outer commit with the same
// scope, original and owner: the durable exact correlation is checked without
// opening erased input. Live/foreign claims are never adopted or changed.
//
// This does not create an execution journal, replacement, output, grant,
// acknowledgement or terminal authorization. Holds precede all input access,
// including retries. No cutoff or family scan is necessary for an exact input.
// Configuration and owner must be immutable/concurrency-safe; use the borrowed
// transaction serially. Only ordinary admitted anonymization is supported.
func (c *Coordinator) StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection, original identity.CommandID, owner RequestKeyPreparationContributor) (UserAnonymizePasswordChangeUnclaimedInputRetirement, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_unclaimed_input_retirement"}
	if ctx == nil || nilQueryDependency(tx) {
		return 0, invalid
	}
	if err := ctx.Err(); err != nil {
		return 0, readFailure(ctx, err)
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, invalid
	}
	shape := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, cascadeErr := identity.ParseCascadeID(string(scope.CascadeID))
	_, originalErr := identity.ParseCommandID(string(original))
	if shape.Validate(scope.TenantID) != nil || cascadeErr != nil || originalErr != nil || scope.Generation == 0 || selection.ID != passwordOutputConsumer || selection.RetentionPolicyVersion == 0 || selection.Contract.Version == 0 || selection.Contract.Fingerprint == ([32]byte{}) {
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
			// Cancellation must not leave the speculative refusal in the outer
			// transaction. Native rollback has a separate bounded cleanup budget.
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			_ = nested.Rollback(cleanup)
		}
	}()
	var marker []byte
	err = nested.QueryRow(call, passwordChangeRetirementAdmissionKeySQL, string(scope.TenantID), string(scope.CascadeID),
		strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(selection.RetentionPolicyVersion, 10),
		selection.Contract.Version, selection.Contract.Fingerprint[:]).Scan(&marker)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if len(marker) != 16 || bytes.Equal(marker, key) || bytes.Equal(marker, make([]byte, 16)) {
		return 0, identity.UnavailableError{}
	}
	inserted, err := nested.Exec(call, insertPasswordChangeRetirementClaimSQL, key, marker)
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if inserted.RowsAffected() != 0 && inserted.RowsAffected() != 1 {
		return 0, identity.UnavailableError{}
	}
	var retired bool
	var retained []byte
	if err := nested.QueryRow(call, lockPasswordChangeRetirementClaimSQL, key).Scan(&retired, &retained); err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if !retired || !bytes.Equal(retained, marker) {
		return 0, identity.ConflictError{}
	}
	admission, err := LockUserAnonymizeConsumerAdmission(call, nested, scope, selection)
	if err != nil {
		return 0, err
	}
	if admission.CommandID != identity.CommandID(base64.RawURLEncoding.EncodeToString(marker)) {
		return 0, identity.ConflictError{}
	}
	if admission.Held {
		if err := nested.Rollback(call); err != nil {
			return 0, readFailure(call, err)
		}
		closed = true
		return UserAnonymizePasswordChangeUnclaimedInputRetirementHeld, nil
	}
	matcher, native := owner.(passwordChangeUnclaimedInputSubjectMatcher)
	if c == nil || c.requestKeys == nil || !validRequestKeyConfig(*c.requestKeys) || !native || nilQueryDependency(matcher) {
		return 0, invalid
	}
	if err := requirePasswordChangeInputRetirement(call, nested); err != nil {
		return 0, err
	}
	var actor string
	var safe, digest, prepared, namespace, input, erased []byte
	var version int64
	var present bool
	fresh := inserted.RowsAffected() == 1
	err = nested.QueryRow(call, lockPasswordChangeRetirementMappingSQL, key, string(scope.TenantID), c.requestKeys.Namespace, fresh).
		Scan(&actor, &safe, &digest, &version, &prepared, &namespace, &input, &present, &erased)
	defer clear(input)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	binding, err := c.passwordChangeRetirementBinding(scope.TenantID, original, owner, actor, safe, digest, version, prepared, namespace)
	if err != nil {
		return 0, err
	}
	if !fresh {
		if present || len(input) != 0 || !bytes.Equal(erased, marker) {
			return 0, identity.ConflictError{}
		}
	} else {
		if !present || len(erased) != 0 || len(input) < 1 || len(input) > maximumPreparationCiphertext {
			return 0, identity.ConflictError{}
		}
		matched, err := matchPasswordChangeRetirementSubject(call, matcher, binding, input, scope.UserID)
		if err != nil {
			return 0, err
		}
		if !matched {
			if err := nested.Rollback(call); err != nil {
				return 0, readFailure(call, err)
			}
			closed = true
			return UserAnonymizePasswordChangeUnclaimedInputRetirementOther, nil
		}
		updated, err := nested.Exec(call, erasePasswordChangeRetirementInputSQL, key, marker, string(scope.TenantID))
		if err != nil || call.Err() != nil {
			return 0, readFailure(call, err)
		}
		if updated.RowsAffected() != 1 {
			return 0, identity.ConflictError{}
		}
	}
	if err := call.Err(); err != nil {
		return 0, readFailure(call, err)
	}
	if err := nested.Commit(call); err != nil {
		return 0, readFailure(call, err)
	}
	closed = true
	return UserAnonymizePasswordChangeUnclaimedInputRetirementStaged, nil
}

func (c *Coordinator) passwordChangeRetirementBinding(tenant identity.TenantID, original identity.CommandID, owner RequestKeyPreparationContributor, actor string, safe, digest []byte, version int64, prepared, namespace []byte) (RequestKeyPreparationBinding, error) {
	var zero RequestKeyPreparationBinding
	requestScope := RequestKeyScope{TenantID: tenant, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: passwordChangeOutputPurpose}
	if !validRequestKeyScope(requestScope) || c.validateRequestPreparation(requestScope, passwordChangeInputRegistration, owner) != nil {
		return zero, invalidRequestKey()
	}
	expectedNamespace := c.requestNamespaceIdentity()
	if version < 1 || version > math.MaxUint32 || len(digest) != 32 || !hmac.Equal(prepared, passwordChangeInputPreparationIdentity[:]) || !hmac.Equal(namespace, expectedNamespace[:]) {
		return zero, identity.UnavailableError{}
	}
	if retained, ok := c.keys.retained[uint32(version)]; !ok || retained == ([32]byte{}) {
		return zero, identity.UnavailableError{}
	}
	policy, err := preparationRequestPolicy(requestScope, safe)
	if err != nil {
		return zero, err
	}
	return RequestKeyPreparationBinding{Namespace: c.requestKeys.Namespace, Scope: requestScope,
		Admission: RequestKeyAdmission{CommandID: original, FingerprintKeyVersion: uint32(version)},
		Feature:   passwordChangeInputRegistration, PolicyVersion: policy, IntentDigest: [32]byte(digest)}, nil
}

func matchPasswordChangeRetirementSubject(ctx context.Context, owner passwordChangeUnclaimedInputSubjectMatcher, binding RequestKeyPreparationBinding, input []byte, subject identity.UserID) (matched bool, err error) {
	defer func() {
		if recover() != nil {
			matched, err = false, identity.UnavailableError{}
		}
	}()
	matched, err = owner.MatchPasswordChangeRequestKeySubject(ctx, binding, input, subject)
	if err != nil || ctx.Err() != nil {
		return false, readFailure(ctx, nil)
	}
	return matched, nil
}

func requirePasswordChangeInputRetirement(ctx context.Context, tx pgx.Tx) error {
	var ready bool
	if err := tx.QueryRow(ctx, passwordChangeRetirementStorageSQL, passwordChangeRetirementReadinessBodies()...).Scan(&ready); err != nil || !ready || ctx.Err() != nil {
		return readFailure(ctx, nil)
	}
	return nil
}

const passwordChangeRetirementAdmissionKeySQL = `SELECT a.command_key
 FROM identity.user_anonymize_cascades a JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.user_id=$4
 AND a.retention_policy_version=$5::text::numeric AND a.operation='identity.user.anonymize' AND a.state='pending'
 AND a.manifest_version='` + userAnonymizeConsumerManifestV1 + `' AND m.consumer_id='` + passwordOutputConsumer + `'
 AND m.contract_version=$6 AND m.contract_fingerprint=$7`

const insertPasswordChangeRetirementClaimSQL = `INSERT INTO identity.identity_command_id_claims
 (command_id,retired,password_change_preparation_retired_by) VALUES($1,true,$2) ON CONFLICT DO NOTHING`

const lockPasswordChangeRetirementClaimSQL = `SELECT retired,password_change_preparation_retired_by
 FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE`

// The existing global command-ID mapping unique key and command PK bound both
// lookups, independent of subject density. The command FK requires its global
// claim, whose lock was already arbitrated before the root. Retry deliberately
// projects no ciphertext; original metadata and durable retirement remain.
const lockPasswordChangeRetirementMappingSQL = `SELECT m.actor_id,m.safe_fields,
 m.fingerprint,m.fingerprint_key_version,m.request_preparation_identity,n.key_identity,
 CASE WHEN $4::boolean AND octet_length(m.request_preparation_ciphertext) BETWEEN 1 AND 1048576 THEN m.request_preparation_ciphertext END,
 m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by
 FROM identity.request_key_mappings m JOIN identity.request_key_namespaces n USING(namespace)
 WHERE m.command_id=$1 AND m.tenant_id=$2 AND m.namespace=$3
 AND m.actor_kind='user' AND m.method='POST' AND m.route_id='` + passwordChangeOutputPurpose + `'
 AND NOT EXISTS (SELECT 1 FROM identity.commands j WHERE (j.tenant_id,j.purpose,j.command_id)=(m.tenant_id,m.route_id,m.command_id))
 FOR UPDATE OF m FOR SHARE OF n`

const erasePasswordChangeRetirementInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$2
 WHERE command_id=$1 AND tenant_id=$3 AND actor_kind='user' AND method='POST'
 AND route_id='` + passwordChangeOutputPurpose + `'
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`

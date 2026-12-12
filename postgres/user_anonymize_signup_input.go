package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSignupInputSelection pins trusted password consumer and
// retention configuration. Never populate it from a submitted command.
type UserAnonymizeSignupInputSelection struct {
	Contract               StatusConsumerContract
	RetentionPolicyVersion uint64
}

// UserAnonymizeSignupInputStatus describes only the original signup request
// input, never a password consumer acknowledgement.
type UserAnonymizeSignupInputStatus uint8

const (
	// UserAnonymizeSignupInputStaged means this transaction disposed of the
	// input or found the same immutable committed disposition.
	UserAnonymizeSignupInputStaged UserAnonymizeSignupInputStatus = iota + 1
	// UserAnonymizeSignupInputAbsent means the subject has no original keyed
	// password signup input. Other registration origins are outside this operation.
	UserAnonymizeSignupInputAbsent
	// UserAnonymizeSignupInputHeld means the current hold prevents disposal.
	UserAnonymizeSignupInputHeld
	// UserAnonymizeSignupInputRetained is an authorized observation for the
	// native password owner to prepare a historical recovery proof.
	UserAnonymizeSignupInputRetained
)

// UserAnonymizeSignupInputResult is provisional until caller commit.
type UserAnonymizeSignupInputResult struct {
	Status UserAnonymizeSignupInputStatus
}

// UserAnonymizeSignupInputCustody carries original ciphertext for its native
// password owner only, which must clear it when done. Close the transaction
// before decrypting. An observation does not authorize recovery or execution.
type UserAnonymizeSignupInputCustody struct {
	Status     UserAnonymizeSignupInputStatus
	Binding    RequestKeyPreparationBinding
	Ciphertext []byte
}

// Format does not expose original input or request binding data.
func (UserAnonymizeSignupInputCustody) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("postgres.UserAnonymizeSignupInputCustody(redacted)"))
}

// MarshalJSON refuses serialization of retained signup input.
func (UserAnonymizeSignupInputCustody) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "user_anonymize_signup_input"}
}

// MarshalText refuses serialization of retained signup input.
func (custody UserAnonymizeSignupInputCustody) MarshalText() ([]byte, error) {
	return custody.MarshalJSON()
}

// UserAnonymizeSignupInputProof carries a separately sealed historical browser
// proof and a digest fencing the exact source observed before sealing it.
type UserAnonymizeSignupInputProof struct {
	SourceDigest [32]byte
	Ciphertext   []byte
}

// Format does not expose the recovery proof or source digest.
func (UserAnonymizeSignupInputProof) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("postgres.UserAnonymizeSignupInputProof(redacted)"))
}

// MarshalJSON refuses serialization of the recovery proof.
func (UserAnonymizeSignupInputProof) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "user_anonymize_signup_input_proof"}
}

// MarshalText refuses serialization of the recovery proof.
func (proof UserAnonymizeSignupInputProof) MarshalText() ([]byte, error) {
	return proof.MarshalJSON()
}

const maximumSignupDispositionProof = 4096

// ReadUserAnonymizeSignupInputCustody observes the original retained input
// under the same borrowed transaction, hold and scope as erasure.
func ReadUserAnonymizeSignupInputCustody(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeSignupInputSelection) (UserAnonymizeSignupInputCustody, error) {
	custody, _, err := lockUserAnonymizeSignupInput(ctx, tx, scope, selection)
	return custody, err
}

// StageUserAnonymizeSignupInputErasure disposes only the original prepared
// request input belonging to the admitted subject's exact committed password
// registration. It retains registration, mapping identity, intent/fingerprint,
// command and effect custody plus the separately sealed browser proof. An
// intact input cannot be erased without binding the proof to its exact bytes.
// The caller owns a finite primary transaction, retains admission locks until
// commit, and rolls back on error. Retry the same scope after uncertain commit.
// Install UserAnonymizeSignupInputMigrationSource before enabling disposal.
func StageUserAnonymizeSignupInputErasure(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeSignupInputSelection, proof UserAnonymizeSignupInputProof) (UserAnonymizeSignupInputResult, error) {
	var zero UserAnonymizeSignupInputResult
	custody, marker, err := lockUserAnonymizeSignupInput(ctx, tx, scope, selection)
	defer clear(custody.Ciphertext)
	if err != nil {
		return zero, err
	}
	if custody.Status != UserAnonymizeSignupInputRetained {
		return UserAnonymizeSignupInputResult{Status: custody.Status}, nil
	}
	if len(proof.Ciphertext) == 0 || len(proof.Ciphertext) > maximumSignupDispositionProof || proof.SourceDigest != sha256.Sum256(custody.Ciphertext) {
		return zero, identity.ConflictError{}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(custody.Binding.Admission.CommandID))
	if err != nil || len(id) != 16 {
		return zero, identity.UnavailableError{}
	}
	update, err := tx.Exec(call, eraseUserAnonymizeSignupInputSQL, string(scope.TenantID), id, marker, proof.Ciphertext)
	if err != nil || call.Err() != nil {
		return zero, readFailure(call, err)
	}
	if update.RowsAffected() != 1 {
		return zero, identity.ConflictError{}
	}
	return UserAnonymizeSignupInputResult{Status: UserAnonymizeSignupInputStaged}, nil
}

func lockUserAnonymizeSignupInput(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeSignupInputSelection) (UserAnonymizeSignupInputCustody, []byte, error) {
	var zero UserAnonymizeSignupInputCustody
	invalid := identity.InvalidInputError{Field: "user_anonymize_signup_input"}
	if ctx == nil {
		return zero, nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return zero, nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return zero, nil, invalid
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, UserAnonymizeConsumerSelection{
		ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil {
		return zero, nil, err
	}
	if admission.Held {
		return UserAnonymizeSignupInputCustody{Status: UserAnonymizeSignupInputHeld}, nil, nil
	}
	marker, err := base64.RawURLEncoding.DecodeString(string(admission.CommandID))
	if err != nil || len(marker) != 16 {
		return zero, nil, identity.UnavailableError{}
	}
	var id, preparation, input, erased, digest, safe []byte
	var namespace, actor, kind string
	var version int64
	var committed, retainedProof bool
	err = tx.QueryRow(call, lockUserAnonymizeSignupInputSQL, string(scope.TenantID), string(scope.UserID)).Scan(
		&id, &committed, &preparation, &input, &erased, &retainedProof, &namespace, &actor, &kind, &digest, &version, &safe,
	)
	if errors.Is(err, pgx.ErrNoRows) && call.Err() == nil {
		return UserAnonymizeSignupInputCustody{Status: UserAnonymizeSignupInputAbsent}, nil, nil
	}
	if err != nil || call.Err() != nil {
		clear(input)
		return zero, nil, readFailure(call, err)
	}
	if !committed || len(id) != 16 {
		clear(input)
		return zero, nil, identity.ConflictError{}
	}
	if len(preparation) == 0 && len(input) == 0 && len(erased) == 0 && !retainedProof {
		return UserAnonymizeSignupInputCustody{Status: UserAnonymizeSignupInputAbsent}, nil, nil
	}
	if !bytes.Equal(preparation, signupInputPreparationIdentity[:]) || (len(input) > 0) == (len(erased) != 0) || retainedProof != (len(erased) != 0) {
		clear(input)
		return zero, nil, identity.ConflictError{}
	}
	if len(erased) != 0 {
		if !bytes.Equal(erased, marker) {
			return zero, nil, identity.ConflictError{}
		}
		return UserAnonymizeSignupInputCustody{Status: UserAnonymizeSignupInputStaged}, nil, nil
	}
	request := RequestKeyScope{TenantID: scope.TenantID, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectKind(kind), Method: "POST", RouteID: signupOutputPurpose}
	if !validRequestKeyScope(request) || len(digest) != 32 || version < 1 || version > math.MaxUint32 || len(input) > 1048576 {
		clear(input)
		return zero, nil, identity.UnavailableError{}
	}
	policy, err := preparationRequestPolicy(request, safe)
	if err != nil {
		clear(input)
		return zero, nil, err
	}
	binding := RequestKeyPreparationBinding{Namespace: namespace, Scope: request, Feature: signupInputFeatureRegistration,
		Admission:     RequestKeyAdmission{CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(id)), FingerprintKeyVersion: uint32(version)},
		PolicyVersion: policy, IntentDigest: [32]byte(digest)}
	return UserAnonymizeSignupInputCustody{Status: UserAnonymizeSignupInputRetained, Binding: binding, Ciphertext: input}, marker, nil
}

// Match the native password signup codec's registration, not just a route
// label. The request input can contain selected account attributes and flow
// state; a different contributor's preparation must not be erased here.
var signupInputFeatureRegistration = FeatureRegistration{
	Contributor: ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1},
	Operation: identity.FeatureOperation{
		Owner: "identity/password", OperationID: signupOutputPurpose, SchemaID: "password-signup", SchemaVersion: 1,
		SubjectRequirement: identity.FeatureSubjectAnonymousFlow, RecordRequirement: identity.FeatureRecordOmitted,
	},
}

var signupInputPreparationIdentity = requestPreparationIdentity(signupInputFeatureRegistration)

// The signup actor is the ingress caller, not the registered subject. Only the
// original registration binding establishes whose retained input this is.
const lockUserAnonymizeSignupInputSQL = `SELECT m.command_id,
 COALESCE(c.state='committed' AND c.terminal_class='committed',false),
 m.request_preparation_identity,m.request_preparation_ciphertext,m.request_preparation_erased_by,
 m.signup_input_recovery_ciphertext IS NOT NULL,m.namespace,m.actor_id,m.actor_kind,m.fingerprint,m.fingerprint_key_version,m.safe_fields
 FROM identity.registration_bindings b
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 JOIN identity.request_key_mappings m ON (m.tenant_id,m.route_id,m.command_id)=(b.tenant_id,b.purpose,b.command_id)
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='` + signupOutputPurpose + `' AND m.method='POST'
 FOR UPDATE OF m FOR SHARE OF b,c`

const eraseUserAnonymizeSignupInputSQL = `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$3,signup_input_recovery_ciphertext=$4
 WHERE tenant_id=$1 AND command_id=$2 AND route_id='` + signupOutputPurpose + `'
 AND request_preparation_ciphertext IS NOT NULL AND request_preparation_erased_by IS NULL`

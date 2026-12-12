package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strconv"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeMFAPrimaryRecordDisposition describes provisional work for one
// exact original non-final password primary. Zero reports no observation.
type UserAnonymizeMFAPrimaryRecordDisposition uint8

const (
	// UserAnonymizeMFAPrimaryRecordStaged means this generation's exact
	// disposition is visible in the borrowed transaction, including a retry.
	UserAnonymizeMFAPrimaryRecordStaged UserAnonymizeMFAPrimaryRecordDisposition = iota + 1
	// UserAnonymizeMFAPrimaryRecordHeld means the live hold prevented any
	// original journal, primary payload or continuation inspection.
	UserAnonymizeMFAPrimaryRecordHeld
)

// StageUserAnonymizeMFAPrimaryRecordErasure removes only the signed non-final
// payload for an exact committed native MFA password challenge matching this
// service's configured operation and original signing-key custody. A trusted
// retention worker supplies the original command and the admitted cascade's
// frozen selection. The kernel checks that admission and current hold before
// any original history is read; password authenticates its canonical original
// payload, and MFA independently verifies its retained continuation association.
// An exact disposed retry verifies its immutable digest and association without
// requiring the destroyed payload. Missing or inconsistent custody is a conflict,
// never evidence of an empty inventory or a completed consumer.
//
// Install all UserAnonymizeMFAPrimaryRecordMigrationSource phases before enabling
// this writer. The caller owns commit/rollback and must preserve admission locks
// until it finishes; every error requires rollback. No command, digest, child,
// continuation, one-use effect or acknowledgement is changed or created.
func (s *SigninService) StageUserAnonymizeMFAPrimaryRecordErasure(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, original identity.CommandID) (UserAnonymizeMFAPrimaryRecordDisposition, error) {
	if ctx == nil || s == nil || s.mfa == nil || !s.repository.configuredWriter() {
		return 0, password.ErrPasswordWork
	}
	if _, finite := ctx.Deadline(); !finite {
		return 0, password.ErrPasswordWork
	}
	bounded, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return 0, err
	}
	origin, err := kernel.ReadUserAnonymizePasswordMFAOrigin(bounded, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	}, original)
	if err != nil {
		return 0, err
	}
	if err := bounded.Err(); err != nil {
		return 0, err
	}
	if origin.Held {
		return UserAnonymizeMFAPrimaryRecordHeld, nil
	}
	if origin.Binding.OperationID != s.operation().OperationID || origin.Binding.CommandID != original ||
		origin.Binding.TenantID != scope.TenantID || origin.Plan.UserID != scope.UserID {
		return 0, identity.ConflictError{}
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(command) != 16 {
		return 0, identity.ConflictError{}
	}
	var disposed bool
	var wire, digest, fingerprint []byte
	defer func() { clear(wire); clear(digest); clear(fingerprint) }()
	var cascade, generation, retention *string
	var revision *uint32
	err = tx.QueryRow(bounded, lockUserAnonymizeMFAPrimaryRecordSQL,
		string(original), string(scope.TenantID), string(scope.UserID), command, origin.Binding.OperationID, maximumSigninRecordBytes).Scan(
		&disposed, &wire, &digest, &cascade, &generation, &revision, &fingerprint, &retention,
	)
	if errors.Is(err, pgx.ErrNoRows) && bounded.Err() == nil {
		return 0, identity.ConflictError{}
	}
	if err != nil {
		return 0, readerFailure(bounded)
	}
	if err := bounded.Err(); err != nil {
		return 0, err
	}
	if len(digest) != sha256.Size {
		return 0, identity.ConflictError{}
	}
	var originalDigest [sha256.Size]byte
	copy(originalDigest[:], digest)
	generationValue := strconv.FormatUint(scope.Generation, 10)
	retentionValue := strconv.FormatUint(selection.RetentionPolicyVersion, 10)
	if disposed {
		if cascade == nil || *cascade != string(scope.CascadeID) || generation == nil || *generation != generationValue ||
			revision == nil || *revision != selection.Contract.Version || !bytes.Equal(fingerprint, selection.Contract.Fingerprint[:]) ||
			retention == nil || *retention != retentionValue {
			return 0, identity.ConflictError{}
		}
	} else {
		if cascade != nil || generation != nil || revision != nil || fingerprint != nil || retention != nil {
			return 0, identity.ConflictError{}
		}
		primary, sum, err := decodeMFASigninPrimary(wire, s.c.VerificationKeys, s.c.Issuer, s.c.Environment,
			auth.ProofID(original), string(scope.TenantID), string(scope.UserID))
		defer clear(primary.Signature)
		if err != nil || primary.Profile != s.mfaPrimaryProfile() || subtle.ConstantTimeCompare(digest, sum[:]) != 1 ||
			!primary.Proof.IssuedAt.Equal(origin.Plan.IssuedAt) || !primary.Proof.ExpiresAt.Equal(origin.Plan.ExpiresAt) {
			return 0, identity.ConflictError{}
		}
		clear(wire)
	}
	if err := mfapg.VerifyHistoricalPasswordContinuation(bounded, tx, origin.Binding, origin.Plan, originalDigest); err != nil {
		if errors.Is(err, identity.ForbiddenError{}) {
			return 0, identity.ConflictError{}
		}
		return 0, err
	}
	if err := bounded.Err(); err != nil {
		return 0, err
	}
	if disposed {
		return UserAnonymizeMFAPrimaryRecordStaged, nil
	}
	tag, err := tx.Exec(bounded, eraseUserAnonymizeMFAPrimaryRecordSQL,
		string(original), string(scope.TenantID), string(scope.UserID), command, origin.Binding.OperationID,
		string(scope.CascadeID), generationValue, selection.Contract.Version, selection.Contract.Fingerprint[:], retentionValue, originalDigest[:])
	if err != nil {
		return 0, readerFailure(bounded)
	}
	if tag.RowsAffected() != 1 {
		return 0, identity.ConflictError{}
	}
	if err := bounded.Err(); err != nil {
		return 0, err
	}
	return UserAnonymizeMFAPrimaryRecordStaged, nil
}

// proof_id is the native primary key and equals the original command ID. The
// kernel has already authenticated its committed frozen challenge and subject.
// Bound material before transfer; a disposed row returns no payload at all.
const lockUserAnonymizeMFAPrimaryRecordSQL = `SELECT record IS NULL,
 CASE WHEN octet_length(record) BETWEEN 1 AND $6 THEN record ELSE NULL END,
 record_digest,erased_cascade_id,erased_generation::text,erased_contract_version,
 erased_contract_fingerprint,erased_retention_policy_version::text
 FROM identity_password.mfa_primary_records
 WHERE proof_id=$1 AND tenant_id=$2 AND user_id=$3 AND command_id=$4 AND purpose=$5
 FOR UPDATE`

const eraseUserAnonymizeMFAPrimaryRecordSQL = `UPDATE identity_password.mfa_primary_records
 SET record=NULL,erased_cascade_id=$6,erased_generation=$7::text::numeric,
 erased_contract_version=$8,erased_contract_fingerprint=$9,erased_retention_policy_version=$10::text::numeric
 WHERE proof_id=$1 AND tenant_id=$2 AND user_id=$3 AND command_id=$4 AND purpose=$5
 AND record IS NOT NULL AND record_digest=$11
 AND num_nonnulls(erased_cascade_id,erased_generation,erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=0`

package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/jackc/pgx/v5"
)

// This private storage value is not authenticated approval. Only a future
// reset-scoped native capture owner may build it after original approver-session,
// CSRF, policy and current authority checks. No public raw-identity issuance or
// acceptance method exists. Provider IO, authentication and Work registration
// are deliberately not approximated by this storage slice.
type adminMFAResetApprovalOriginal struct {
	reference                mfa.AdminMFAResetApprovalReference
	intent                   mfa.AdminMFAResetIntent
	policyID                 string
	policyVersion            uint64
	authorityNamespace       string
	approverUserVersion      uint64
	approverAuthorityVersion uint64
	capturedAt               time.Time
	validUntil               time.Time
}

func (adminMFAResetApprovalOriginal) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.adminMFAResetApprovalOriginal(redacted)"))
}

func (o adminMFAResetApprovalOriginal) validate() error {
	if o.reference.Validate() != nil || o.intent.Validate() != nil || o.policyVersion == 0 || o.approverUserVersion == 0 || o.approverAuthorityVersion == 0 {
		return invalidAuthority()
	}
	if _, err := identity.ParseIdentifierID(o.policyID); err != nil {
		return invalidAuthority()
	}
	s := o.intent.Spec()
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), SubjectID: authorization.SubjectID(s.ApproverID), PolicyNamespace: o.authorityNamespace}
	if scope.Validate() != nil || len(o.authorityNamespace) > 128 || !adminMFAResetApprovalTime(o.capturedAt) || !adminMFAResetApprovalTime(o.validUntil) || !o.capturedAt.Before(o.validUntil) {
		return invalidAuthority()
	}
	return nil
}

// The native capture owner must normalize trusted timestamps before freezing
// them. Reject precision loss rather than quietly changing an original cutoff
// when PostgreSQL stores the record at microsecond precision.
func adminMFAResetApprovalTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999 && t.Nanosecond()%1000 == 0
}

func (o adminMFAResetApprovalOriginal) digest() ([32]byte, error) {
	if err := o.validate(); err != nil {
		return [32]byte{}, err
	}
	return o.intent.Digest()
}

func (o adminMFAResetApprovalOriginal) args() ([]any, error) {
	digest, err := o.digest()
	if err != nil {
		return nil, err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(o.reference.ID()))
	if err != nil || len(id) != 16 {
		return nil, invalidAuthority()
	}
	s := o.intent.Spec()
	return []any{string(s.TenantID), id, string(s.UserID), string(s.AdministratorID), string(s.ApproverID), int16(s.Target), string(s.FactorID), strconv.FormatUint(s.ExpectedAuthorityVersion, 10), digest[:], o.policyID, strconv.FormatUint(o.policyVersion, 10), o.authorityNamespace, strconv.FormatUint(o.approverUserVersion, 10), strconv.FormatUint(o.approverAuthorityVersion, 10), o.capturedAt.UTC(), o.validUntil.UTC()}, nil
}

// Store callbacks must borrow the same future coordinator Work invocation for
// every call. There is intentionally no public constructor, Pool/transaction
// fallback or concrete Work adapter until reset-specific registration and
// transactional actor/policy rechecks exist. These functions never commit.
type adminMFAResetApprovalStore struct{ sql totpAttemptSQL }

// retainAdminMFAResetApproval stages one original immutable row. A conflicting
// retry may match its original cutoff but cannot renew or replace any field.
// This private helper is storage only, not approval issuance or authorization.
// Every returned error must abort the owning native transaction.
func retainAdminMFAResetApproval(ctx context.Context, store adminMFAResetApprovalStore, original adminMFAResetApprovalOriginal) error {
	if err := adminMFAResetApprovalStoreReady(ctx, store); err != nil {
		return err
	}
	args, err := original.args()
	if err != nil {
		return err
	}
	n, err := store.sql.exec(ctx, adminMFAResetApprovalInsertSQL, args...)
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if n < 0 || n > 1 {
		return invalidAuthority()
	}
	_, err = lockOriginalAdminMFAResetApproval(ctx, store, original)
	return err
}

// lockOriginalAdminMFAResetApproval locks exactly one original approval record
// by its primary key and compares every retained binding in the same statement.
// It returns only provisional reservation attribution, never a granted proof.
func lockOriginalAdminMFAResetApproval(ctx context.Context, store adminMFAResetApprovalStore, original adminMFAResetApprovalOriginal) ([]byte, error) {
	if err := adminMFAResetApprovalStoreReady(ctx, store); err != nil {
		return nil, err
	}
	args, err := original.args()
	if err != nil {
		return nil, err
	}
	var reserved []byte
	err = store.sql.query(ctx, adminMFAResetApprovalLockSQL, args, &reserved)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, identity.ForbiddenError{}
	}
	if err != nil {
		return nil, attemptStoreError(ctx, err)
	}
	if reserved != nil {
		if _, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(reserved)); err != nil {
			return nil, invalidAuthority()
		}
	}
	return reserved, nil
}

// reserveOriginalAdminMFAResetApproval stages an irreversible single-command
// association inside the reset's own transaction. Original matching, approval
// cutoff and current actor/policy fences are separate: the future registered
// owner must hold those fences before invoking this helper. It must preserve
// journal reservation on unknown commit and cannot admit a second command.
// Returning nil means only a staged row reservation, never a committed reset.
func reserveOriginalAdminMFAResetApproval(ctx context.Context, store adminMFAResetApprovalStore, original adminMFAResetApprovalOriginal, command identity.CommandBinding) error {
	if err := adminMFAResetApprovalStoreReady(ctx, store); err != nil {
		return err
	}
	if err := original.validate(); err != nil {
		return err
	}
	s := original.intent.Spec()
	if _, err := identity.ParseCommandID(string(command.CommandID)); err != nil || command.CommandID == original.reference.ID() || command.TenantID != s.TenantID || command.UserID != s.UserID || command.ActorID != s.AdministratorID || command.ActorKind != authorization.SubjectUser || command.OperationID != "identity.admin.mfa-reset" || command.PolicyID != original.policyID || command.PolicyVersion != original.policyVersion {
		return invalidAuthority()
	}
	reserved, err := lockOriginalAdminMFAResetApproval(ctx, store, original)
	if err != nil {
		return err
	}
	var now time.Time
	// Read database time after the row lock is acquired; time observed before a
	// blocking lock wait must not extend an expired approval's acceptance.
	if err := store.sql.query(ctx, `SELECT clock_timestamp()`, nil, &now); err != nil {
		return attemptStoreError(ctx, err)
	}
	if !adminMFAResetApprovalTime(now) || now.Before(original.capturedAt) || !now.Before(original.validUntil) {
		return identity.ForbiddenError{}
	}
	if reserved != nil {
		if identity.CommandID(base64.RawURLEncoding.EncodeToString(reserved)) != command.CommandID {
			return identity.ForbiddenError{}
		}
		return identity.CallerCause(ctx)
	}
	args, err := original.args()
	if err != nil {
		return err
	}
	commandID, _ := base64.RawURLEncoding.Strict().DecodeString(string(command.CommandID))
	args = append(args, commandID)
	n, err := store.sql.exec(ctx, adminMFAResetApprovalReserveSQL, args...)
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return identity.CallerCause(ctx)
}

func adminMFAResetApprovalStoreReady(ctx context.Context, store adminMFAResetApprovalStore) error {
	if ctx == nil || store.sql.query == nil || store.sql.exec == nil {
		return invalidAuthority()
	}
	return identity.CallerCause(ctx)
}

const adminMFAResetApprovalInsertSQL = `INSERT INTO identity_mfa.admin_reset_approvals(
tenant_id,approval_id,user_id,administrator_id,approver_id,factor_target,factor_id,factor_authority_version,intent_digest,
policy_id,policy_version,authority_namespace,approver_user_version,approver_authority_version,captured_at,valid_until)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::numeric,$9,$10,$11::numeric,$12,$13::numeric,$14::numeric,$15,$16)
ON CONFLICT(tenant_id,approval_id) DO NOTHING`

// The primary-key lookup bounds examined rows independently of the remaining
// exact-match predicates. Never filter by current factor generation alone or
// select a latest approval: altered intent must not hide an original reservation.
const adminMFAResetApprovalIntentWhereSQL = `tenant_id=$1 AND approval_id=$2
AND user_id=$3 AND administrator_id=$4 AND approver_id=$5 AND factor_target=$6 AND factor_id=$7
AND factor_authority_version=$8::numeric AND intent_digest=$9`

const adminMFAResetApprovalOriginalWhereSQL = adminMFAResetApprovalIntentWhereSQL + ` AND policy_id=$10 AND policy_version=$11::numeric
AND authority_namespace=$12 AND approver_user_version=$13::numeric AND approver_authority_version=$14::numeric
AND captured_at=$15 AND valid_until=$16`

const adminMFAResetApprovalLockSQL = `SELECT reserved_command_id FROM identity_mfa.admin_reset_approvals WHERE ` + adminMFAResetApprovalOriginalWhereSQL + ` FOR UPDATE`

const adminMFAResetApprovalReserveSQL = `UPDATE identity_mfa.admin_reset_approvals SET reserved_command_id=$17 WHERE ` + adminMFAResetApprovalOriginalWhereSQL + ` AND reserved_command_id IS NULL`

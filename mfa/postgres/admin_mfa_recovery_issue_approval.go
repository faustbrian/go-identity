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

// Storage-only original custody, never current approval. Native capture
// authenticates the independent approver and freezes the exact proposed intent
// and exclusive deadline. Issuance must independently fence current policy,
// mutable authority, the committed reset and the verified channel. This type
// has no public constructor.
type adminMFARecoveryIssueApprovalOriginal struct {
	reference                mfa.AdminMFARecoveryIssueApprovalReference
	intent                   mfa.AdminMFARecoveryIssueIntent
	policyID                 string
	policyVersion            uint64
	authorityNamespace       string
	approverUserVersion      uint64
	approverAuthorityVersion uint64
	capturedAt               time.Time
	validUntil               time.Time
}

func (adminMFARecoveryIssueApprovalOriginal) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.adminMFARecoveryIssueApprovalOriginal(redacted)"))
}

func (o adminMFARecoveryIssueApprovalOriginal) validate() error {
	if o.reference.Validate() != nil || o.intent.Validate() != nil || o.policyVersion == 0 || o.approverUserVersion == 0 || o.approverAuthorityVersion == 0 {
		return invalidAuthority()
	}
	if _, err := identity.ParseIdentifierID(o.policyID); err != nil {
		return invalidAuthority()
	}
	s := o.intent.Spec()
	if o.reference.ID() == s.ResetCommandID {
		return invalidAuthority()
	}
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), SubjectID: authorization.SubjectID(s.ApproverID), PolicyNamespace: o.authorityNamespace}
	if scope.Validate() != nil || len(o.authorityNamespace) > 128 {
		return invalidAuthority()
	}
	// Reuse the native custody owner's exact PostgreSQL microsecond rule; no
	// silent rounding may renew or otherwise change the original cutoff.
	if !adminMFAResetApprovalTime(o.capturedAt) || !adminMFAResetApprovalTime(o.validUntil) || !o.capturedAt.Before(o.validUntil) {
		return invalidAuthority()
	}
	return nil
}

func (o adminMFARecoveryIssueApprovalOriginal) args() ([]any, error) {
	if err := o.validate(); err != nil {
		return nil, err
	}
	digest, err := o.intent.Digest()
	if err != nil {
		return nil, err
	}
	approvalID, err := base64.RawURLEncoding.Strict().DecodeString(string(o.reference.ID()))
	if err != nil || len(approvalID) != 16 {
		return nil, invalidAuthority()
	}
	s := o.intent.Spec()
	resetID, err := base64.RawURLEncoding.Strict().DecodeString(string(s.ResetCommandID))
	if err != nil || len(resetID) != 16 {
		return nil, invalidAuthority()
	}
	return []any{
		string(s.TenantID), approvalID, string(s.UserID), string(s.AdministratorID), string(s.ApproverID),
		resetID, strconv.FormatUint(s.ResetFactorAuthorityVersion, 10), string(s.ResetCascadeID), strconv.FormatUint(s.ResetCascadeGeneration, 10),
		string(s.IdentifierKind), string(s.IdentifierID), strconv.FormatUint(s.IdentifierVersion, 10), strconv.FormatUint(s.VerificationVersion, 10), digest[:],
		o.policyID, strconv.FormatUint(o.policyVersion, 10), o.authorityNamespace,
		strconv.FormatUint(o.approverUserVersion, 10), strconv.FormatUint(o.approverAuthorityVersion, 10), o.capturedAt.UTC(), o.validUntil.UTC(),
	}, nil
}

// Borrow only the same registered native callback's live SQL custody. There is
// no public constructor, Pool fallback, transaction opener or commit authority.
// Authentication and keyed command admission are intentionally not emulated.
type adminMFARecoveryIssueApprovalStore struct{ sql totpAttemptSQL }

// retainAdminMFARecoveryIssueApproval stages one original immutable record.
// An exact retry may match but cannot renew or replace its deadline or intent.
// Every error must abort the owning native transaction. Nil means staged storage
// only, not a committed capture or independently authenticated approval.
func retainAdminMFARecoveryIssueApproval(ctx context.Context, store adminMFARecoveryIssueApprovalStore, original adminMFARecoveryIssueApprovalOriginal) error {
	if err := adminMFARecoveryIssueApprovalStoreReady(ctx, store); err != nil {
		return err
	}
	args, err := original.args()
	if err != nil {
		return err
	}
	n, err := store.sql.exec(ctx, adminMFARecoveryIssueApprovalInsertSQL, args...)
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if n < 0 || n > 1 {
		return invalidAuthority()
	}
	_, err = lockOriginalAdminMFARecoveryIssueApproval(ctx, store, original)
	return err
}

// lockOriginalAdminMFARecoveryIssueApproval performs one primary-key-bounded
// original match and row lock. It returns reservation attribution only, never
// proof of approval, reset commit, current channel verification or permission.
func lockOriginalAdminMFARecoveryIssueApproval(ctx context.Context, store adminMFARecoveryIssueApprovalStore, original adminMFARecoveryIssueApprovalOriginal) ([]byte, error) {
	if err := adminMFARecoveryIssueApprovalStoreReady(ctx, store); err != nil {
		return nil, err
	}
	args, err := original.args()
	if err != nil {
		return nil, err
	}
	var reserved []byte
	err = store.sql.query(ctx, adminMFARecoveryIssueApprovalLockSQL, args, &reserved)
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

// reserveOriginalAdminMFARecoveryIssueApproval stages a one-command association
// in the issue command's borrowed transaction. The native coordinator must
// already own that exact keyed command/journal reservation, original session /
// CSRF custody and current actor/policy/channel/reset fences. This helper cannot
// establish those prerequisites from a CommandBinding. Command/claim foreign
// keys preserve purpose and global-ID custody, not successful authentication or
// commit. Unknown commit keeps the original reservation; never select a new
// command or approval on retry. Nil is not committed recovery issuance.
func reserveOriginalAdminMFARecoveryIssueApproval(ctx context.Context, store adminMFARecoveryIssueApprovalStore, original adminMFARecoveryIssueApprovalOriginal, command identity.CommandBinding) error {
	if err := adminMFARecoveryIssueApprovalStoreReady(ctx, store); err != nil {
		return err
	}
	if err := original.validate(); err != nil {
		return err
	}
	s := original.intent.Spec()
	operation := adminMFARecoveryIssueActorOperation()
	if command.ValidateFor(operation) != nil || command.CommandID == original.reference.ID() || command.CommandID == s.ResetCommandID {
		return invalidAuthority()
	}
	if command.TenantID != s.TenantID || command.UserID != s.UserID || command.RecordID != string(s.UserID) {
		return invalidAuthority()
	}
	if command.ActorID != s.AdministratorID || command.ActorKind != authorization.SubjectUser || command.PolicyID != original.policyID || command.PolicyVersion != original.policyVersion {
		return invalidAuthority()
	}
	reserved, err := lockOriginalAdminMFARecoveryIssueApproval(ctx, store, original)
	if err != nil {
		return err
	}
	var now time.Time
	// Observe database time after the potentially blocking original row lock.
	// A lock wait must never extend the captured exclusive deadline.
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
	n, err := store.sql.exec(ctx, adminMFARecoveryIssueApprovalReserveSQL, args...)
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return identity.CallerCause(ctx)
}

func adminMFARecoveryIssueApprovalStoreReady(ctx context.Context, store adminMFARecoveryIssueApprovalStore) error {
	if ctx == nil || store.sql.query == nil || store.sql.exec == nil {
		return invalidAuthority()
	}
	return identity.CallerCause(ctx)
}

const adminMFARecoveryIssueApprovalInsertSQL = `INSERT INTO identity_mfa.admin_recovery_issue_approvals(
tenant_id,approval_id,user_id,administrator_id,approver_id,reset_command_id,reset_factor_authority_version,reset_cascade_id,reset_cascade_generation,
identifier_kind,identifier_id,identifier_version,verification_version,intent_digest,policy_id,policy_version,authority_namespace,
approver_user_version,approver_authority_version,captured_at,valid_until)
VALUES($1,$2,$3,$4,$5,$6,$7::numeric,$8,$9::numeric,$10,$11,$12::numeric,$13::numeric,$14,$15,$16::numeric,$17,$18::numeric,$19::numeric,$20,$21)
ON CONFLICT(tenant_id,approval_id) DO NOTHING`

// The primary-key lookup bounds examined rows regardless of the exact-match
// predicates. Never discover a latest approval or silently update stale fields.
const adminMFARecoveryIssueApprovalOriginalWhereSQL = `tenant_id=$1 AND approval_id=$2
AND user_id=$3 AND administrator_id=$4 AND approver_id=$5 AND reset_command_id=$6
AND reset_factor_authority_version=$7::numeric AND reset_cascade_id=$8 AND reset_cascade_generation=$9::numeric
AND identifier_kind=$10 AND identifier_id=$11 AND identifier_version=$12::numeric AND verification_version=$13::numeric AND intent_digest=$14
AND policy_id=$15 AND policy_version=$16::numeric AND authority_namespace=$17
AND approver_user_version=$18::numeric AND approver_authority_version=$19::numeric AND captured_at=$20 AND valid_until=$21`

const adminMFARecoveryIssueApprovalLockSQL = `SELECT reserved_command_id FROM identity_mfa.admin_recovery_issue_approvals WHERE ` + adminMFARecoveryIssueApprovalOriginalWhereSQL + ` FOR UPDATE`

const adminMFARecoveryIssueApprovalReserveSQL = `UPDATE identity_mfa.admin_recovery_issue_approvals SET reserved_command_id=$22 WHERE ` + adminMFARecoveryIssueApprovalOriginalWhereSQL + ` AND reserved_command_id IS NULL`

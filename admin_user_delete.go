package identity

import (
	"fmt"
	"io"
)

// AdminUserDeleteOperation is the administrative user deletion request. It
// admits the identity_delete cascade for another user; a user deleting their
// own account uses DeletionRequestOperation (POST /v1/deletion/request).
const AdminUserDeleteOperation = "identity.admin.user-delete"

// AdminUserDeleteRequest is one administrator's deletion of another user.
// The expected versions are the target's user version, security authority
// version, privacy epoch and legal-hold version the administrator observed;
// RetentionPolicyVersion must equal the deployment's configured retention
// policy. Reason is a registered bounded code. IdempotencyKey selects the
// original command: a retry with the same key replays it.
//
// The caller must authenticate Actor before calling; the owner authorizes it.
type AdminUserDeleteRequest struct {
	IdempotencyKey           IdempotencyKey
	Actor, Target            UserID
	Reason                   PolicyReason
	ExpectedUserVersion      uint64
	ExpectedAuthorityVersion uint64
	ExpectedPrivacyEpoch     uint64
	ExpectedLegalHoldVersion uint64
	RetentionPolicyVersion   uint64
}

// Validate checks structure only. It authorizes nothing.
func (r AdminUserDeleteRequest) Validate() error {
	if r.IdempotencyKey == (IdempotencyKey{}) || !validDirectoryID(string(r.Actor)) || !validDirectoryID(string(r.Target)) || !validStatusReason(string(r.Reason)) ||
		!canAdvanceAnonymizeVersion(r.ExpectedUserVersion) || !canAdvanceAnonymizeVersion(r.ExpectedAuthorityVersion) || !canAdvanceAnonymizeVersion(r.ExpectedPrivacyEpoch) ||
		r.ExpectedLegalHoldVersion == 0 || r.RetentionPolicyVersion == 0 {
		return InvalidInputError{Field: "admin_user_delete"}
	}
	return nil
}

// Format withholds the target, actor and key.
func (AdminUserDeleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.AdminUserDeleteRequest(redacted)")
}

// AdminUserDeleteResult is the original command's committed pending
// admission: the target is suspended and deletion-pending, its authority is
// denied, and every identity_delete consumer starts pending. It never reports
// consumer cleanup, erasure or terminal deletion. LegalHold is the hold the
// admission observed; held data stays with its consumers under the retention
// policy.
type AdminUserDeleteResult struct {
	CommandID              CommandID
	CascadeID              CascadeID
	Generation             uint64
	UserVersion            uint64
	AuthorityVersion       uint64
	PrivacyEpoch           uint64
	LegalHold              bool
	LegalHoldVersion       uint64
	RetentionPolicyVersion uint64
	Status                 RevocationStatus
	ManifestVersion        string
}

// Validate checks that r is the pending admission of request.
func (r AdminUserDeleteResult) Validate(request AdminUserDeleteRequest) error {
	_, cascade := ParseCascadeID(string(r.CascadeID))
	_, command := decodeID(string(r.CommandID))
	if cascade != nil || !command || r.Generation != 1 || r.Status != RevocationPending || r.ManifestVersion != DeletionManifestVersion ||
		r.UserVersion != request.ExpectedUserVersion+1 || r.AuthorityVersion != request.ExpectedAuthorityVersion+1 || r.PrivacyEpoch != request.ExpectedPrivacyEpoch+1 ||
		r.LegalHoldVersion != request.ExpectedLegalHoldVersion || r.RetentionPolicyVersion != request.RetentionPolicyVersion {
		return InvalidInputError{Field: "admin_user_delete_result"}
	}
	return nil
}

// AdminUserDeleteErrorKind is the closed set of admin user deletion failures.
type AdminUserDeleteErrorKind string

const (
	// AdminUserDeleteInvalidInput is a malformed request or a retention policy
	// version other than the configured one.
	AdminUserDeleteInvalidInput AdminUserDeleteErrorKind = "invalid-input"
	// AdminUserDeleteForbidden is a policy denial or an inactive actor.
	AdminUserDeleteForbidden AdminUserDeleteErrorKind = "forbidden"
	// AdminUserDeleteSelfTarget refuses an administrator deleting themselves;
	// they use DeletionRequestOperation instead.
	AdminUserDeleteSelfTarget AdminUserDeleteErrorKind = "self-target"
	// AdminUserDeleteUnauthenticated is administrator session custody that
	// failed its recheck inside the command.
	AdminUserDeleteUnauthenticated AdminUserDeleteErrorKind = "unauthenticated"
	// AdminUserDeleteConflict is a target version or fence that moved, a
	// target whose deletion or anonymization is already pending, an actor
	// whose authority changed between the policy decision and the command, a
	// catalog revision that moved past the one the policy decided at, or a
	// same-key retry with another reason.
	AdminUserDeleteConflict AdminUserDeleteErrorKind = "conflict"
	// AdminUserDeleteSoleOwner refuses a target that is the sole owner of an
	// active organization.
	AdminUserDeleteSoleOwner AdminUserDeleteErrorKind = "sole-owner"
	// AdminUserDeleteLastAdministrator refuses a target that is the last
	// active holder of the administrator role.
	AdminUserDeleteLastAdministrator AdminUserDeleteErrorKind = "last-administrator"
	// AdminUserDeleteOwnershipUnbounded refuses a target whose organization
	// ownership exceeds what the sole-owner check reads in one bound; it is
	// definite and replayed on the same key.
	AdminUserDeleteOwnershipUnbounded AdminUserDeleteErrorKind = "ownership-unbounded"
	// AdminUserDeleteUnavailable is a definite outage: nothing committed, and
	// the same key keeps replaying it, so retry with a new key.
	AdminUserDeleteUnavailable AdminUserDeleteErrorKind = "unavailable"
	// AdminUserDeleteCancelled and AdminUserDeleteDeadlineExceeded are
	// definite interruptions journaled on the original key.
	AdminUserDeleteCancelled        AdminUserDeleteErrorKind = "cancelled"
	AdminUserDeleteDeadlineExceeded AdminUserDeleteErrorKind = "deadline-exceeded"
	// AdminUserDeleteUnknownCommit means the outcome is not known; retry with
	// the same key to recover it.
	AdminUserDeleteUnknownCommit AdminUserDeleteErrorKind = "unknown-commit"
)

// AdminUserDeleteError is one closed failure. CommandID is set only for
// AdminUserDeleteUnknownCommit.
type AdminUserDeleteError struct {
	Kind      AdminUserDeleteErrorKind
	CommandID CommandID
}

func (e AdminUserDeleteError) Error() string { return "identity: admin user delete " + string(e.Kind) }

package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// FeatureFailureCode is a closed native failure classification retained in the
// existing protected journal result, never arbitrary error text or payload.
// Zero denotes unchanged legacy behavior. A code alone grants no authority.
// Codes are journaled by number: they are append-only, so never reorder,
// remove or reuse one; add new codes after the last.
type FeatureFailureCode uint8

const (
	// FeatureFailureUniqueness retains an original uniqueness conflict (HTTP409).
	FeatureFailureUniqueness FeatureFailureCode = iota + 1
	// FeatureFailurePrecondition retains an original version precondition (HTTP412).
	FeatureFailurePrecondition
	// FeatureFailureConflict retains an original generic resource conflict (HTTP409).
	FeatureFailureConflict
	// FeatureFailureInvalidGroupMember retains an original missing, foreign or
	// wrong-type member denial for Group create/replace/PATCH. It is never a
	// User denial or a Group DELETE result; it establishes no member authority.
	FeatureFailureInvalidGroupMember
	// FeatureFailureGroupMissing is the original no-effect Bulk Group 404.
	FeatureFailureGroupMissing
	// FeatureFailureGroupVersionRequired is the original no-effect Bulk Group 428.
	FeatureFailureGroupVersionRequired
	// FeatureFailureSCIMBulkDependency is the original no-effect SCIM Bulk
	// result for a durably failed dependency. It is scoped to a denial plan.
	FeatureFailureSCIMBulkDependency
	// FeatureFailureUserMissing is the original no-effect Bulk User 404.
	FeatureFailureUserMissing
	// FeatureFailureUserVersionRequired is the original no-effect Bulk User 428.
	FeatureFailureUserVersionRequired
	// FeatureFailureUserVersionMismatch is a Bulk User 412 detected before an update intent exists.
	FeatureFailureUserVersionMismatch
	// FeatureFailureGroupCreateInvalidValue is the original no-effect Bulk
	// Group-create schema denial, not an invalid member returned during Apply.
	FeatureFailureGroupCreateInvalidValue
	// FeatureFailureBulkChildInvalid retains a malformed child without a
	// resource operation or allocation. It cannot represent a write failure.
	FeatureFailureBulkChildInvalid
	// FeatureFailureSCIMBulkInvalidValue retains an original pre-write Bulk
	// User or Group invalidValue denial without granting mutation authority.
	FeatureFailureSCIMBulkInvalidValue
	// FeatureFailureSCIMBulkMutability retains an original pre-write Bulk
	// User or Group create/replace/PATCH mutability denial.
	FeatureFailureSCIMBulkMutability
	// FeatureFailureSCIMBulkInvalidSyntax retains an original pre-Prepare Bulk
	// User or Group create/replace invalidSyntax denial.
	FeatureFailureSCIMBulkInvalidSyntax
	// FeatureFailureSCIMBulkInvalidPath retains an original pre-Prepare Bulk
	// User or Group PATCH invalidPath denial.
	FeatureFailureSCIMBulkInvalidPath
	// FeatureFailureSCIMBulkUntypedBadRequest retains an original pre-Prepare
	// Bulk User or Group bad request that has no SCIM error type.
	FeatureFailureSCIMBulkUntypedBadRequest
	// FeatureFailureSCIMBulkNoTarget retains an original snapshot-derived Bulk
	// User or Group PATCH noTarget denial without granting mutation authority.
	FeatureFailureSCIMBulkNoTarget
	// FeatureFailureOAuthProxyAlreadyRetired retains a no-change conflict when
	// the OAuth owner confirms that another command already retired the target.
	FeatureFailureOAuthProxyAlreadyRetired
	// FeatureFailureOneTapOriginAlreadySettled retains a no-change conflict when
	// the native One Tap owner confirms the original flow is already terminal.
	FeatureFailureOneTapOriginAlreadySettled
	// FeatureFailureAdminRoleUnknownID retains an original admin role set
	// refused because the catalog lacked a referenced ID (invalid input).
	FeatureFailureAdminRoleUnknownID
	// FeatureFailureAdminRoleCatalogMoved retains an original admin role set
	// refused because its bound catalog revision was no longer current.
	FeatureFailureAdminRoleCatalogMoved
	// FeatureFailureAdminRoleRetiringID retains an original admin role set
	// refused because it added an ID the catalog is retiring (invalid input).
	FeatureFailureAdminRoleRetiringID
	// FeatureFailurePlatformCatalogMoved retains an original platform catalog
	// command refused because its bound policy version was no longer current.
	FeatureFailurePlatformCatalogMoved
	// FeatureFailurePlatformActorMoved retains an original platform catalog
	// command refused because the actor's authority version moved after the
	// decision.
	FeatureFailurePlatformActorMoved
	// FeatureFailureAdminRoleSessionRefused retains an original admin role set
	// refused because the administrator session custody failed its recheck
	// inside the Work (unauthenticated).
	FeatureFailureAdminRoleSessionRefused
	// FeatureFailurePlatformSessionRefused retains an original platform
	// catalog or drain command refused because the administrator session
	// custody failed its recheck inside the Work.
	FeatureFailurePlatformSessionRefused
	// FeatureFailureAdminDeleteSessionRefused retains an original admin user
	// deletion refused because the administrator session custody failed its
	// recheck inside the Work (unauthenticated).
	FeatureFailureAdminDeleteSessionRefused
	// FeatureFailureAdminDeleteSoleOwner retains an original admin user
	// deletion refused because the target is the sole owner of an active
	// organization.
	FeatureFailureAdminDeleteSoleOwner
	// FeatureFailureAdminDeleteLastAdministrator retains an original admin
	// user deletion refused because the target is the last active holder of
	// the administrator role.
	FeatureFailureAdminDeleteLastAdministrator
	// FeatureFailureOTPSendLimited retains an original OTP issuance refused
	// by its send family's resend interval or hourly send limit (HTTP 429).
	// The waiting time is not journaled; owners recompute it on replay.
	FeatureFailureOTPSendLimited
	// FeatureFailureAdminDeleteOwnershipUnbounded retains an original admin
	// user deletion refused because the target owns more organizations than
	// the sole-owner check reads in one bound.
	FeatureFailureAdminDeleteOwnershipUnbounded
	// FeatureFailureOrganizationDeletionHeld retains an original organization
	// deletion admission refused because the organization's legal hold is
	// placed.
	FeatureFailureOrganizationDeletionHeld
	// FeatureFailureOrganizationDeletionHoldUninitialized retains an original
	// organization deletion admission refused because the organization's
	// legal hold was never initialized (Unknown). The operator initializes it
	// unheld through the organization hold owner before deletion.
	FeatureFailureOrganizationDeletionHoldUninitialized
	// FeatureFailureDeletionSoleOwner retains an original self-service
	// deletion request or confirmation refused because the user is the sole
	// owner of an organization in any state. Only the deletion owner stages
	// it; no feature operation may journal it.
	FeatureFailureDeletionSoleOwner
	// FeatureFailureDeletionOwnershipUnbounded retains an original
	// self-service deletion request or confirmation refused because the
	// user's organization ownership exceeds what the sole-owner check reads
	// in one bound. Only the deletion owner stages it.
	FeatureFailureDeletionOwnershipUnbounded
	// FeatureFailurePreparationDenied retains a risk denial journaled before
	// the generation start marker of an allowlisted request (HTTP 403).
	FeatureFailurePreparationDenied
	// FeatureFailurePreparationThrottled retains a risk throttle journaled
	// before the generation start marker of an allowlisted request (HTTP
	// 429). Its journal result also carries the instant the wait ends.
	FeatureFailurePreparationThrottled
	// FeatureFailurePasswordBreached retains a password refused during
	// generation because screening found it in a breach corpus (HTTP 422).
	// Only the coordinator journals it, from a registered owner's generation
	// refusal on the closed generation-refusal allowlist.
	FeatureFailurePasswordBreached
)

func (c FeatureFailureCode) valid() bool {
	return c >= FeatureFailureUniqueness && c <= FeatureFailurePasswordBreached
}

// organizationDeletionOperation is go-organization's native deletion
// admission descriptor. Only it may journal the organization deletion codes.
func organizationDeletionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.delete", SchemaID: "organization-deletion", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// organizationDeletionFailureCode reports the codes only organization
// deletion admission, acting for a user, may journal.
func organizationDeletionFailureCode(c FeatureFailureCode) bool {
	return c == FeatureFailureOrganizationDeletionHeld || c == FeatureFailureOrganizationDeletionHoldUninitialized
}

// adminRoleFailureCode reports the four codes only the admin role set owner,
// acting for a user, may journal.
func adminRoleFailureCode(c FeatureFailureCode) bool {
	return c == FeatureFailureAdminRoleUnknownID || c == FeatureFailureAdminRoleCatalogMoved || c == FeatureFailureAdminRoleRetiringID || c == FeatureFailureAdminRoleSessionRefused
}

// platformFailureCode reports the codes only the platform catalog owners,
// acting for a control-plane user, may journal.
func platformFailureCode(c FeatureFailureCode) bool {
	return c == FeatureFailurePlatformCatalogMoved || c == FeatureFailurePlatformActorMoved || c == FeatureFailurePlatformSessionRefused
}

// adminDeleteFailureCode reports the codes only the admin user deletion
// owner, acting for a user, may journal.
func adminDeleteFailureCode(c FeatureFailureCode) bool {
	return c == FeatureFailureAdminDeleteSessionRefused || c == FeatureFailureAdminDeleteSoleOwner || c == FeatureFailureAdminDeleteLastAdministrator || c == FeatureFailureAdminDeleteOwnershipUnbounded
}

// deletionFailureCode reports the codes only the self-service deletion
// owner journals, for a deletion request or confirmation.
func deletionFailureCode(c FeatureFailureCode) bool {
	return c == FeatureFailureDeletionSoleOwner || c == FeatureFailureDeletionOwnershipUnbounded
}

// userFailureCode reports the codes journaled for a user actor rather than a
// service account.
func userFailureCode(c FeatureFailureCode) bool {
	return adminRoleFailureCode(c) || platformFailureCode(c) || adminDeleteFailureCode(c) || organizationDeletionFailureCode(c)
}

// userFailureSubject is the plan subject type a user-actor code requires of
// its operation, or empty for any other operation.
func userFailureSubject(op identity.FeatureOperation) string {
	if op == adminUserRoleSetOperation() || op == platformDrainOperation() {
		return adminUserRoleSetRecord
	}
	if op == adminUserDeleteOperation() {
		return adminUserDeleteRecord
	}
	if op == organizationDeletionOperation() {
		return "organization"
	}
	return platformSubject(op.OperationID)
}

// TypedFeatureFailureError reports an acknowledged original NotCommitted
// terminal conflict. Unwrap preserves existing identity.ConflictError handling.
// Code is finite, not a receipt or mutation authority. Constructing/returning
// this error cannot attach detail to a journal; only a matching native Work
// method can stage it, followed by known rollback and fenced terminal commit.
type TypedFeatureFailureError struct{ Code FeatureFailureCode }

func (TypedFeatureFailureError) Error() string { return "identity: feature conflict" }
func (TypedFeatureFailureError) Unwrap() error { return identity.ConflictError{} }

func featureFailureError(code FeatureFailureCode) error {
	if code == 0 {
		return nil
	}
	if preparationDenialCode(code) {
		// Only a preparation journal holds a pre-start refusal, read through
		// journalFailureError; any other reader fails closed.
		return identity.UnavailableError{}
	}
	return TypedFeatureFailureError{Code: code}
}

func featureFailureSubject(op identity.FeatureOperation) string {
	if op == SCIMBulkInvalidChildOperation() {
		return "scim_bulk_child"
	}
	if op == scimUserCreationOperation() || scimBulkUserMutation(op) {
		return "scim_user"
	}
	switch op.OperationID {
	case "identity.scim.group-create", "identity.scim.group-replace", "identity.scim.group-patch", "identity.scim.group-delete":
		expected := identity.FeatureOperation{Owner: "scim", OperationID: op.OperationID, SchemaID: op.OperationID + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
		if op.OperationID == "identity.scim.group-patch" {
			expected.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		}
		if op == expected {
			return "scim_group"
		}
	}
	return ""
}

func featureFailureCodeAllowed(op identity.FeatureOperation, code FeatureFailureCode) bool {
	if deletionFailureCode(code) {
		return false
	}
	if code == FeatureFailureOTPSendLimited {
		return otpIssuanceOperation(op)
	}
	if preparationDenialCode(code) {
		return deniableOperation(op)
	}
	if generationRefusalCode(code) {
		return generationRefusalAllowed(op, code)
	}
	if adminDeleteFailureCode(code) || op == adminUserDeleteOperation() {
		return adminDeleteFailureCode(code) && op == adminUserDeleteOperation()
	}
	if organizationDeletionFailureCode(code) || op == organizationDeletionOperation() {
		return organizationDeletionFailureCode(code) && op == organizationDeletionOperation()
	}
	if adminRoleFailureCode(code) || op == adminUserRoleSetOperation() {
		return adminRoleFailureCode(code) && op == adminUserRoleSetOperation()
	}
	if op == platformDrainOperation() {
		// A drain command journals only its session refusal.
		return code == FeatureFailurePlatformSessionRefused
	}
	if platformFailureCode(code) || platformCatalogOperation(op.OperationID) {
		return platformFailureCode(code) && platformCatalogOperation(op.OperationID) && op == platformOperation(op.OperationID)
	}
	if code == FeatureFailureOAuthProxyAlreadyRetired {
		return op == OAuthProxyOriginRetirementOperation()
	}
	if code == FeatureFailureOneTapOriginAlreadySettled {
		return op == OneTapOriginRetirementOperation()
	}
	if op.OperationID == scimBulkInvalidChildID {
		return op == SCIMBulkInvalidChildOperation() && scimBulkInvalidChildDenialCode(code)
	}
	if op == scimManagedBulkDeleteOperation() {
		switch code {
		case FeatureFailureConflict, FeatureFailurePrecondition, FeatureFailureSCIMBulkDependency,
			FeatureFailureUserMissing, FeatureFailureUserVersionRequired, FeatureFailureUserVersionMismatch,
			FeatureFailureSCIMBulkInvalidValue, FeatureFailureSCIMBulkUntypedBadRequest:
			return true
		default:
			return false
		}
	}
	if code == FeatureFailureBulkChildInvalid {
		return false
	}
	subject := featureFailureSubject(op)
	if subject == "" || !code.valid() {
		return false
	}
	if code == FeatureFailureInvalidGroupMember {
		// DELETE affects only the Group projection, never its member resources.
		return subject == "scim_group" && op.OperationID != "identity.scim.group-delete"
	}
	if scimBulkDenialCode(code) {
		switch code {
		case FeatureFailureSCIMBulkInvalidValue, FeatureFailureSCIMBulkUntypedBadRequest:
			return true // The exact native User/Group tuple was checked above.
		case FeatureFailureSCIMBulkMutability:
			return op.OperationID != "identity.scim.user-delete" && op.OperationID != "identity.scim.group-delete"
		case FeatureFailureSCIMBulkInvalidSyntax:
			return op.OperationID == "identity.scim.user-create" || op.OperationID == "identity.scim.user-replace" ||
				op.OperationID == "identity.scim.group-create" || op.OperationID == "identity.scim.group-replace"
		case FeatureFailureSCIMBulkInvalidPath, FeatureFailureSCIMBulkNoTarget:
			return op.OperationID == "identity.scim.user-patch" || op.OperationID == "identity.scim.group-patch"
		case FeatureFailureSCIMBulkDependency:
			return subject == "scim_group" || scimBulkUserMutation(op)
		case FeatureFailureUserMissing, FeatureFailureUserVersionRequired, FeatureFailureUserVersionMismatch:
			return scimBulkUserMutation(op)
		case FeatureFailureGroupCreateInvalidValue:
			return subject == "scim_group" && op.OperationID == "identity.scim.group-create"
		default:
			return scimBulkGroupMutation(op)
		}
	}
	return true
}

func validFeatureFailureResult(q claimRequest, r identity.CommandResult, code FeatureFailureCode, class string) bool {
	if code == 0 {
		return true
	}
	if deletionFailureCode(code) {
		op := r.Binding.OperationID
		return class == "conflict" && r.Outcome == identity.CommitOutcomeNotCommitted && q.feature == nil && r.Feature == nil &&
			(op == identity.DeletionRequestOperation || op == identity.DeletionConfirmOperation) && r.Binding.ActorKind == authorization.SubjectUser
	}
	if preparationDenialCode(code) || generationRefusalCode(code) {
		return class == "denied" && r.Outcome == identity.CommitOutcomeNotCommitted && q.feature != nil && featureFailureCodeAllowed(*q.feature, code) && r.Feature != nil && r.Feature.Operation == *q.feature
	}
	if code == FeatureFailureOTPSendLimited {
		return class == "conflict" && r.Outcome == identity.CommitOutcomeNotCommitted && q.feature != nil && featureFailureCodeAllowed(*q.feature, code) && otpSendLimitedActor(*q.feature, r.Binding) && r.Feature != nil && r.Feature.Operation == *q.feature
	}
	actor := authorization.SubjectServiceAccount
	if userFailureCode(code) {
		actor = authorization.SubjectUser
	}
	if class != "conflict" || r.Outcome != identity.CommitOutcomeNotCommitted || q.feature == nil || !featureFailureCodeAllowed(*q.feature, code) || r.Binding.ActorKind != actor || r.Feature == nil || r.Feature.Operation != *q.feature {
		return false
	}
	if *q.feature == scimManagedBulkDeleteOperation() {
		_, _, err := featureAuditRecordScope(r.Binding, *q.feature, "scim_user", scimBulkApplyChildAudit)
		return err == nil
	}
	return true
}

// DenyFeature captures a finite denial only during a registered participant's
// synchronous Apply with its original command. The admin role set and
// platform catalog codes are accepted only for their own user-actor
// operations. For SCIM it accepts the
// closed SCIM User/Group create/replace/PATCH/delete v1 schemas with matching
// resource targets, or the denial-only malformed child bound to its own
// command record. A service actor is required. InvalidGroupMember is additionally
// limited to Group member-writing operations. Copies retain original command
// custody; reconstructed commands deny.
// The same active invocation may refine an already-poisoned ordinary core CAS
// Conflict, but cannot upgrade cancellation, dependency, authorization or other
// failures. Close owned query rows before calling. Invalid calls retain no
// detail and poison usable Work. Returned/foreign/expired handles deny.
//
// This returns ordinary Conflict immediately and stages no SQL or receipt.
// Detail becomes a TypedFeatureFailureError only after Coordinator.Abort proves
// rollback and commits the fenced failure audit and terminal result. Uncertain
// rollback/commit never discloses a finite result. Work remains serial-use.
func (w Work) DenyFeature(ctx context.Context, p FeatureExecutionContributor, command identity.Command, code FeatureFailureCode) error {
	if w.state == nil || w.state.closed || w.state.ctx == nil {
		return invalidWork()
	}
	reject := func(err error) error { w.state.featureFailure = 0; return w.fail(w.state.ctx, err) }
	if ctx == nil {
		return reject(invalidWork())
	}
	if err := w.state.ctx.Err(); err != nil {
		return reject(err)
	}
	if err := ctx.Err(); err != nil {
		return reject(err)
	}
	if w.state.failed != nil {
		if _, ok := w.state.failed.(identity.ConflictError); !ok {
			return reject(w.state.failed)
		}
	}
	s := w.state
	invocationMatches := s.featureApplying && sameParticipant(s.featureInvocation, p) && s.featureApplyCommand != nil && *s.featureApplyCommand == command
	if s.rows != nil || !invocationMatches {
		return reject(invalidWork())
	}
	if preparationDenialCode(code) || generationRefusalCode(code) {
		// Only the coordinator journals a pre-start or generation refusal,
		// never Work.
		return reject(invalidWork())
	}
	if code == FeatureFailureOTPSendLimited {
		if s.feature == nil || !featureFailureCodeAllowed(s.feature.Operation, code) || !otpSendLimitedActor(s.feature.Operation, s.binding) || !otpSendLimitedSubject(s.feature.Operation, s.subjectType, s.binding) {
			return reject(invalidWork())
		}
	} else if userFailureCode(code) {
		if s.feature == nil || !featureFailureCodeAllowed(s.feature.Operation, code) || s.subjectType != userFailureSubject(s.feature.Operation) || s.binding.ActorKind != authorization.SubjectUser {
			return reject(invalidWork())
		}
	} else {
		resourceMatches := s.feature != nil && scimBulkChildContributorMatches(*s.feature) && featureFailureCodeAllowed(s.feature.Operation, code) && s.subjectType == featureFailureSubject(s.feature.Operation)
		if !resourceMatches || s.binding.ActorKind != authorization.SubjectServiceAccount {
			return reject(invalidWork())
		}
	}
	if s.generation == 0 || s.execution == nil || s.execution.coordinator == nil || !s.execution.coordinator.owns(w) {
		return reject(invalidWork())
	}
	spec, ok := command.Feature()
	r := s.execution.reservation
	if !ok || spec.Binding != s.binding || spec.Operation != s.feature.Operation || r.plan == nil || r.plan.binding != s.binding || r.plan.feature == nil || *r.plan.feature != *s.feature || r.plan.fingerprint == ([32]byte{}) || r.journal.generation != s.generation {
		return reject(invalidWork())
	}
	if s.feature.Operation == scimManagedBulkDeleteOperation() && r.plan.scimBulkDenial == 0 && !scimBulkUnavailablePlan(r.plan) {
		return reject(invalidWork())
	}
	if (scimBulkDenialCode(code) || r.plan.scimBulkDenial != 0) && r.plan.scimBulkDenial != code {
		return reject(invalidWork())
	}
	entry, err := s.execution.coordinator.registry.selectFeatureOperation(*s.feature)
	if err != nil || !sameParticipant(entry.contributor, p) || s.featureFailure != 0 && s.featureFailure != code {
		return reject(invalidWork())
	}
	s.featureFailure = code
	return w.fail(ctx, identity.ConflictError{})
}

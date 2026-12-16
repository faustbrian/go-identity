package mfa

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// AdminMFAResetIntentSpec proposes the exact reset and distinct human actors.
// Actor IDs are correlations, not authenticated identity or approval. Version
// is the user's aggregate factor authority, not an individual factor version.
// Reason is sensitive, required, and bounded to 1024 bytes with no controls.
type AdminMFAResetIntentSpec struct {
	TenantID                 identity.TenantID
	UserID                   identity.UserID
	AdministratorID          identity.ActorID
	ApproverID               identity.ActorID
	Target                   FactorTarget
	FactorID                 FactorID
	ExpectedAuthorityVersion uint64
	Reason                   string
}

// AdminMFAResetIntent is an immutable structural intent. Zero denies. Neither
// construction nor possession grants authentication, approval or Work access.
type AdminMFAResetIntent struct{ spec AdminMFAResetIntentSpec }

// NewAdminMFAResetIntent freezes an exact reset scope without performing IO.
// It never infers all-factor scope from an absent factor or substitutes actors.
func NewAdminMFAResetIntent(spec AdminMFAResetIntentSpec) (AdminMFAResetIntent, error) {
	intent := AdminMFAResetIntent{spec: spec}
	if err := intent.Validate(); err != nil {
		return AdminMFAResetIntent{}, err
	}
	intent.spec.TenantID = identity.TenantID(strings.Clone(string(spec.TenantID)))
	intent.spec.UserID = identity.UserID(strings.Clone(string(spec.UserID)))
	intent.spec.AdministratorID = identity.ActorID(strings.Clone(string(spec.AdministratorID)))
	intent.spec.ApproverID = identity.ActorID(strings.Clone(string(spec.ApproverID)))
	intent.spec.FactorID = FactorID(strings.Clone(string(spec.FactorID)))
	intent.spec.Reason = strings.Clone(spec.Reason)
	return intent, nil
}

// Spec returns a caller-owned snapshot, never an approval credential.
func (i AdminMFAResetIntent) Spec() AdminMFAResetIntentSpec { return i.spec }

// Validate checks only immutable structure. Current authorization, proof
// custody, independently approved intent and authority fences remain mandatory.
func (i AdminMFAResetIntent) Validate() error {
	s := i.spec
	bad := func() error { return identity.InvalidInputError{Field: "admin_mfa_reset"} }
	for _, id := range []string{string(s.TenantID), string(s.UserID), string(s.AdministratorID), string(s.ApproverID)} {
		if _, err := identity.ParseIdentifierID(id); err != nil {
			return bad()
		}
	}
	if s.AdministratorID == s.ApproverID || s.ApproverID == identity.ActorID(s.UserID) || s.ExpectedAuthorityVersion == 0 || s.ExpectedAuthorityVersion == math.MaxUint64 || !validAdminMFAResetReason(s.Reason) {
		return bad()
	}
	switch s.Target {
	case OneFactor:
		if _, err := identity.ParseCommandID(string(s.FactorID)); err != nil {
			return bad()
		}
	case AllFactors:
		if s.FactorID != "" {
			return bad()
		}
	default:
		return bad()
	}
	return nil
}

func validAdminMFAResetReason(reason string) bool {
	if len(reason) == 0 || len(reason) > 1024 || !utf8.ValidString(reason) || strings.TrimSpace(reason) == "" {
		return false
	}
	for _, r := range reason {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// AdminMFAResetApprovalReference is an opaque original native-record locator,
// never authentication, a portable approval token or a granted proof. Anyone can
// parse a structurally valid locator; only the native owner's protected lookup
// can establish an independently captured approval. Zero denies. The reference
// must not select, renew or replace the approved intent or its original deadline.
type AdminMFAResetApprovalReference struct{ id identity.CommandID }

// ParseAdminMFAResetApprovalReference reconstructs only a bounded canonical
// nonzero native-record ID. It does not issue, load or validate an approval.
func ParseAdminMFAResetApprovalReference(raw string) (AdminMFAResetApprovalReference, error) {
	id, err := identity.ParseCommandID(raw)
	if err != nil {
		return AdminMFAResetApprovalReference{}, identity.InvalidInputError{Field: "admin_mfa_reset_approval_reference"}
	}
	return AdminMFAResetApprovalReference{id: identity.CommandID(strings.Clone(string(id)))}, nil
}

// ID exposes the exact locator for a trusted native lookup, not its approval.
func (r AdminMFAResetApprovalReference) ID() identity.CommandID { return r.id }

// Validate checks locator syntax only. Missing native state must fail closed.
func (r AdminMFAResetApprovalReference) Validate() error {
	_, err := ParseAdminMFAResetApprovalReference(string(r.id))
	return err
}

// AdminMFAResetApprovalCaptureRequest is optional native preparation input for
// an approver acting with their own credentials. It is not a third public
// recovery operation or an implemented approval issuer. A native owner must
// independently validate the approver's original session, CSRF and current
// authority, and retain an exact immutable intent binding and original cutoff.
// It must never ask the approver to delegate credentials to the reset initiator.
type AdminMFAResetApprovalCaptureRequest struct {
	Intent    AdminMFAResetIntent
	Approver  session.GetResult
	CSRFToken session.CSRFToken
	Caller    authorization.DecisionContext
}

// ValidateAt checks original approver custody and exact intent correlations;
// it grants no approval and performs no IO, CSRF consumption or durable capture.
func (r AdminMFAResetApprovalCaptureRequest) ValidateAt(now time.Time) error {
	if err := r.Intent.Validate(); err != nil {
		return err
	}
	spec := r.Intent.Spec()
	return validateResetAdministrator(r.Approver, r.Caller, spec.TenantID, spec.ApproverID, spec.UserID, now)
}

// AdminMFAResetRequest borrows only the reset administrator's original session
// custody. Approval is only the original independently captured record locator.
// Native admission must load, authenticate, fence and reserve its exact intent
// and original approver/deadline/current authority in this reset's Work before
// any effect. Neither the approver's session nor their CSRF crosses this seam.
// No such approval owner is implemented or selected by this contract.
type AdminMFAResetRequest struct {
	Intent         AdminMFAResetIntent
	CommandID      identity.CommandID
	IdempotencyKey identity.IdempotencyKey
	Administrator  session.GetResult
	CSRFToken      session.CSRFToken
	Caller         authorization.DecisionContext
	Approval       AdminMFAResetApprovalReference
}

// ValidateAt checks original session custody, freshness and exact actor/target
// correlations at trusted current time. It is not approval validation or a
// transactional authorization decision. No clock or storage is accessed.
func (r AdminMFAResetRequest) ValidateAt(now time.Time) error {
	if r.Intent.Validate() != nil || r.Approval.Validate() != nil || r.IdempotencyKey == (identity.IdempotencyKey{}) {
		return identity.InvalidInputError{Field: "admin_mfa_reset"}
	}
	if r.CommandID != "" {
		if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
			return identity.InvalidInputError{Field: "admin_mfa_reset"}
		}
	}
	spec := r.Intent.Spec()
	return validateResetAdministrator(r.Administrator, r.Caller, spec.TenantID, spec.AdministratorID, spec.UserID, now)
}

func validateResetAdministrator(observation session.GetResult, caller authorization.DecisionContext, tenant identity.TenantID, actor identity.ActorID, target identity.UserID, now time.Time) error {
	if observation.ValidateAt(now) != nil {
		return identity.ForbiddenError{}
	}
	binding, err := observation.Session.Bindings()
	if err != nil || binding.TenantID != tenant || identity.ActorID(binding.UserID) != actor {
		return identity.ForbiddenError{}
	}
	lifetime, err := observation.Session.Lifetime(now)
	if err != nil || !lifetime.Fresh {
		return identity.ForbiddenError{}
	}
	request := caller.Request
	if caller.Validate() != nil || caller.PolicyRevision == 0 || request.Tenant != authorization.TenantID(tenant) || request.Subject.Kind != authorization.SubjectUser || request.Subject.ID != authorization.SubjectID(actor) || request.Action != "identity.admin.mfa-reset" || request.Resource.Type != "identity.user" || request.Resource.ID != authorization.ResourceID(target) {
		return identity.ForbiddenError{}
	}
	return nil
}

// AdminMFAResetResult is credential-free historical metadata. AuthorityVersion
// is present only for a known committed reset; it is not a recovery capability
// or authorization to issue one. Fresh execution and recovery expose no secret,
// replacement code, bearer, session or factor projection.
type AdminMFAResetResult struct {
	CommandID        identity.CommandID
	Outcome          identity.CommitOutcome
	AuthorityVersion uint64
}

// Validate rejects contradictions between durable observation and generation.
func (r AdminMFAResetResult) Validate() error {
	bad := func() error { return identity.InvalidInputError{Field: "admin_mfa_reset_result"} }
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return bad()
	}
	switch r.Outcome {
	case identity.CommitOutcomeCommitted:
		if r.AuthorityVersion == 0 {
			return bad()
		}
	case identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress:
		if r.AuthorityVersion != 0 {
			return bad()
		}
	default:
		return bad()
	}
	return nil
}

// AdminMFAResetService is an unselected native dependency, not an implementation
// or extension-point authorization system. An implementation must use the
// established authorization/session owners plus independently authenticated
// reset-scoped approval; impersonation approvals cannot substitute for it.
// Approval capture is a separate native preparation boundary, not a public
// recovery operation. The reset executor must accept only its opaque reference,
// never the approver's reusable credential or CSRF custody. Before reset effects,
// the same Work must load/fence/reserve the originally captured exact intent,
// both distinct identities, current approver authority and original validity.
//
// TRANSACTION_CONTRACT.md "Composed lifecycle and reconciliation commands"
// requires one coordinator commit for factor authority increment, selected
// factor erasure, whole recovery-set retirement, trusted-device/pending-proof
// invalidation, affected session revocation, factor.reset.v1, lifecycle cascade,
// audit, outbox and keyed result. Unknown keeps the original generation reserved;
// retry cannot select today's authority or repeat effects. Preserve viable
// policy-compliant recovery without creating a session or replacement material.
//
// Recovery authenticates current result access to the original command scope
// without requiring old session/CSRF custody or replaying approval or reset.
// Recovery issuance is a different operation and can begin only after this
// generation commits. No default service, HTTP selector or Work is added here.
type AdminMFAResetService interface {
	AdminMFAReset(context.Context, AdminMFAResetRequest) (AdminMFAResetResult, error)
	RecoverAdminMFAReset(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (AdminMFAResetResult, error)
}

// Format prevents diagnostics from traversing sensitive intent.
func (AdminMFAResetIntentSpec) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFAResetIntentSpec(redacted)"))
}

// MarshalJSON refuses implicit intent export.
func (AdminMFAResetIntentSpec) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }

// MarshalText refuses implicit text/map-key export.
func (AdminMFAResetIntentSpec) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

// LogValue exposes only a fixed marker.
func (AdminMFAResetIntentSpec) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFAResetIntentSpec(redacted)")
}

// Format prevents diagnostics from traversing retained intent.
func (AdminMFAResetIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFAResetIntent(redacted)"))
}

// MarshalJSON refuses implicit intent export.
func (AdminMFAResetIntent) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }

// MarshalText refuses implicit text/map-key export.
func (AdminMFAResetIntent) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

// LogValue exposes only a fixed marker.
func (AdminMFAResetIntent) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFAResetIntent(redacted)")
}

// Format prevents diagnostics from traversing original authentication custody.
func (AdminMFAResetRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFAResetRequest(redacted)"))
}

// MarshalJSON refuses implicit authentication export.
func (AdminMFAResetRequest) MarshalJSON() ([]byte, error) { return nil, identity.ForbiddenError{} }

// MarshalText refuses implicit text/map-key export.
func (AdminMFAResetRequest) MarshalText() ([]byte, error) { return nil, identity.ForbiddenError{} }

// LogValue exposes only a fixed marker.
func (AdminMFAResetRequest) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFAResetRequest(redacted)")
}

// Format prevents diagnostics from traversing original approver custody.
func (AdminMFAResetApprovalCaptureRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFAResetApprovalCaptureRequest(redacted)"))
}

// MarshalJSON refuses implicit approver authentication export.
func (AdminMFAResetApprovalCaptureRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText refuses implicit text/map-key export.
func (AdminMFAResetApprovalCaptureRequest) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue exposes only a fixed marker.
func (AdminMFAResetApprovalCaptureRequest) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFAResetApprovalCaptureRequest(redacted)")
}

// Format prevents diagnostics from traversing an approval locator.
func (AdminMFAResetApprovalReference) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFAResetApprovalReference(redacted)"))
}

// MarshalJSON refuses implicit approval-reference export.
func (AdminMFAResetApprovalReference) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText refuses implicit text/map-key export.
func (AdminMFAResetApprovalReference) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue exposes only a fixed marker.
func (AdminMFAResetApprovalReference) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFAResetApprovalReference(redacted)")
}

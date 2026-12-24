package identity

import (
	"fmt"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
)

// LifecycleCascadeKind names a selected identity-owned cascade, not completion.
// Unknown kinds deny until their exact scope and consumer contract is supported.
type LifecycleCascadeKind string

const (
	// FactorResetCascade starts the exact approved administrative reset cleanup.
	// Factor authority is already advanced; unavailable consumers remain pending.
	FactorResetCascade LifecycleCascadeKind = "lifecycle.cascade.factor_reset"
	// IdentifierRemovalCascade starts cleanup after the identifier authority
	// mutation. Old-address authentication must already deny at admission.
	IdentifierRemovalCascade LifecycleCascadeKind = "lifecycle.cascade.identifier_remove"
	// IdentifierChangeCascade starts cleanup after atomic identifier replacement.
	// The old value is already retired and cannot authenticate during cleanup.
	IdentifierChangeCascade LifecycleCascadeKind = "lifecycle.cascade.identifier_change"
	// PasswordCompromiseCascade starts cleanup after a password compromise.
	// The password is already disabled and every authority bound to the old
	// credential version already denies; consumers only clean up and notify.
	PasswordCompromiseCascade LifecycleCascadeKind = "lifecycle.cascade.password_compromise"
)

// PasswordCompromiseOperationID is the identity/password operation that
// admits a PasswordCompromiseCascade.
const PasswordCompromiseOperationID = "identity.password.mark-compromised"

// LifecycleCascadeAdmission is a historical pending owner admission, never
// authentication authority or asynchronous completion. Generation is initially
// one; AuthorityVersion is the identifier dimension for removal and change,
// or the factor dimension for reset. IdentifierID is empty for factor reset.
// Owners retains the exact manifest including unavailable consumers. Scope IDs
// are pseudonymous personal data; explicit JSON is for protected receipt storage
// or authorized projection. Treat values as immutable; Clone copies collections.
type LifecycleCascadeAdmission struct {
	CascadeID           CascadeID
	Generation          uint64
	Kind                LifecycleCascadeKind
	TenantID            TenantID
	UserID              UserID
	IdentifierID        IdentifierID
	AuthorityVersion    uint64
	ManifestVersion     string
	Status              RevocationStatus
	Owners              []RevocationOwnerReceipt
	ExternalLimitations []PolicyReason
}

// IdentifierRemovalConsumers returns the complete ordered version-one semantic
// consumer set. Missing adapters remain pending, never implicitly not-applicable.
// The caller owns this new slice; mutation cannot change the retained manifest.
func IdentifierRemovalConsumers() []string {
	return []string{"identity/password", "identity/email", "identity/phone", "identity/magiclink", "identity/otp", "organization", "identity/delivery", "sso", "identity/risk", "audit"}
}

// IdentifierChangeConsumers returns the exact version-one change manifest.
// Its consumers match the removal set in LIFECYCLE_CONSUMERS.md; neither set
// acknowledges asynchronous completion merely because replacement committed.
func IdentifierChangeConsumers() []string { return IdentifierRemovalConsumers() }

// FactorResetConsumers returns the complete ordered version-one reset manifest
// from LIFECYCLE_CONSUMERS.md. Native factor effects do not acknowledge webauthn,
// passkey, session, cache or audit cleanup; unavailable adapters remain pending.
func FactorResetConsumers() []string {
	return []string{"identity/mfa", "webauthn", "passkey", "identity/session", "identity/session/valkey", "audit"}
}

// PasswordCompromiseConsumers returns the complete ordered version-one
// password compromise manifest from LIFECYCLE_CONSUMERS.md. Missing adapters
// remain pending, never implicitly not-applicable.
func PasswordCompromiseConsumers() []string {
	return []string{"identity/session", "identity/session/valkey", "identity/password", "capability/postgres", "identity/mfa", "identity/oauth", "oauth-server", "identity/delivery", "audit"}
}

// Validate checks exact pending admission shape and command scope, not database
// durability, current authority or consumer acknowledgement. Self and explicitly
// authorized administrative removal retain the target's scope, not the actor's.
// Native command admission owns authorization of a distinct human actor. Noncommitted
// outcomes must not carry this receipt; CommandResult enforces that distinction.
func (r LifecycleCascadeAdmission) Validate(b CommandBinding) error {
	if b.OperationID == "identity.admin.mfa-reset" {
		return r.validateFactorReset(b)
	}
	if b.OperationID == PasswordCompromiseOperationID {
		return r.validatePasswordCompromise(b)
	}
	invalid := InvalidInputError{Field: "cascade_admission"}
	op := identifierLifecycleFeatureOperation(b.OperationID)
	if b.ValidateFor(op) != nil || op.Owner == "identity/phone" && string(b.ActorID) != string(b.UserID) {
		return invalid
	}
	if _, err := ParseCascadeID(string(r.CascadeID)); err != nil {
		return invalid
	}
	kind := IdentifierRemovalCascade
	if b.OperationID == "identity.phone.update" {
		kind = IdentifierChangeCascade
	}
	if r.Generation != 1 || r.Kind != kind || r.TenantID != b.TenantID || r.UserID != b.UserID || string(r.IdentifierID) != b.RecordID || r.AuthorityVersion <= 1 || r.ManifestVersion != "identity-lifecycle-consumers-v1" || r.Status != RevocationPending || len(r.ExternalLimitations) != 0 || b.ActorKind != authorization.SubjectUser {
		return invalid
	}
	for _, id := range []string{string(r.TenantID), string(r.UserID), string(r.IdentifierID)} {
		if !validDirectoryID(id) {
			return invalid
		}
	}
	consumers := IdentifierRemovalConsumers()
	if kind == IdentifierChangeCascade {
		consumers = IdentifierChangeConsumers()
	}
	if len(r.Owners) != len(consumers) {
		return invalid
	}
	for i, owner := range r.Owners {
		if owner.Owner != consumers[i] || owner.Status != RevocationPending {
			return invalid
		}
	}
	return nil
}

// validateFactorReset validates admission only, not approval, factor erasure or
// downstream acknowledgement. RecordID names the user-wide factor authority,
// never an identifier or selected individual factor. CommandResult separately
// binds AuthorityVersion to the exact positive factor version transition.
func (r LifecycleCascadeAdmission) validateFactorReset(b CommandBinding) error {
	invalid := InvalidInputError{Field: "cascade_admission"}
	if b.ValidateFor(adminMFAResetLifecycleFeatureOperation()) != nil || b.ActorKind != authorization.SubjectUser || b.RecordID != string(b.UserID) {
		return invalid
	}
	if _, err := ParseCascadeID(string(r.CascadeID)); err != nil {
		return invalid
	}
	if r.Generation != 1 || r.Kind != FactorResetCascade || r.TenantID != b.TenantID || r.UserID != b.UserID || r.IdentifierID != "" || r.AuthorityVersion <= 1 || r.ManifestVersion != "identity-lifecycle-consumers-v1" || r.Status != RevocationPending || len(r.ExternalLimitations) != 0 {
		return invalid
	}
	consumers := FactorResetConsumers()
	if len(r.Owners) != len(consumers) {
		return invalid
	}
	for i, owner := range r.Owners {
		if owner.Owner != consumers[i] || owner.Status != RevocationPending {
			return invalid
		}
	}
	return nil
}

// validatePasswordCompromise validates admission only, not the compromise,
// its authorization or any consumer acknowledgement. RecordID names the
// compromised password reference; AuthorityVersion is the user's advanced
// credential authority version, the dimension the cascade names.
func (r LifecycleCascadeAdmission) validatePasswordCompromise(b CommandBinding) error {
	invalid := InvalidInputError{Field: "cascade_admission"}
	if b.UserID == "" || !validDirectoryID(string(b.UserID)) || !validDirectoryID(b.RecordID) || b.ActorKind != authorization.SubjectUser && b.ActorKind != authorization.SubjectServiceAccount {
		return invalid
	}
	if _, err := ParseCascadeID(string(r.CascadeID)); err != nil {
		return invalid
	}
	if r.Generation != 1 || r.Kind != PasswordCompromiseCascade || r.TenantID != b.TenantID || r.UserID != b.UserID || r.IdentifierID != "" || r.AuthorityVersion <= 1 || r.ManifestVersion != "identity-lifecycle-consumers-v1" || r.Status != RevocationPending || len(r.ExternalLimitations) != 0 {
		return invalid
	}
	consumers := PasswordCompromiseConsumers()
	if len(r.Owners) != len(consumers) {
		return invalid
	}
	for i, owner := range r.Owners {
		if owner.Owner != consumers[i] || owner.Status != RevocationPending {
			return invalid
		}
	}
	return nil
}

func adminMFAResetLifecycleFeatureOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset", SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired}
}

// Only these exact native owners may admit a shared identifier cascade. Phone
// mutations remain self-only; adding another feature is not implicit permission
// to borrow its receipt or acknowledge any downstream cleanup.
func identifierLifecycleFeatureOperation(operation string) FeatureOperation {
	var owner string
	switch operation {
	case "identity.email.address-remove":
		owner = "identity/email"
	case "identity.phone.remove", "identity.phone.update":
		owner = "identity/phone"
	default:
		return FeatureOperation{}
	}
	return FeatureOperation{Owner: owner, OperationID: operation, SchemaID: operation + ".native-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired}
}

// Clone returns caller-owned collections without changing admission identity.
func (r LifecycleCascadeAdmission) Clone() LifecycleCascadeAdmission {
	r.Owners = slices.Clone(r.Owners)
	r.ExternalLimitations = slices.Clone(r.ExternalLimitations)
	return r
}

// Format omits pseudonymous scope and historical command correlation.
func (LifecycleCascadeAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("identity.LifecycleCascadeAdmission(redacted)"))
}

package mfa

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// AdminMFARecoveryIssueIntentSpec proposes recovery issuance after one exact
// reset generation. Reset fields are durable lookup references, not an asserted
// successful outcome. Native admission must establish that reset committed for
// this tenant and target, with these factor and cascade generations. Pending
// cascade consumers do not prevent issuance after the reset commits.
//
// Actors are correlations, not authenticated identity or approval. Recovery
// issuance needs its own fresh administrator and independently authenticated,
// distinct, non-target approver; a reset approval does not grant issuance.
// Identifier fields select an original verified email or phone record without
// exposing its address. Admission must recheck that exact verified record and
// current policy, never discover a replacement channel. Reason is sensitive,
// required, and bounded to 1024 bytes with no controls.
type AdminMFARecoveryIssueIntentSpec struct {
	TenantID                    identity.TenantID
	UserID                      identity.UserID
	AdministratorID             identity.ActorID
	ApproverID                  identity.ActorID
	ResetCommandID              identity.CommandID
	ResetFactorAuthorityVersion uint64
	ResetCascadeID              identity.CascadeID
	ResetCascadeGeneration      uint64
	IdentifierKind              identity.IdentifierKind
	IdentifierID                identity.IdentifierID
	IdentifierVersion           uint64
	VerificationVersion         uint64
	Reason                      string
}

// AdminMFARecoveryIssueIntent freezes structural scope only. Construction and
// possession grant no authentication, commit evidence, approval or capability.
// This contract neither captures approval nor selects an issuance operation.
type AdminMFARecoveryIssueIntent struct {
	spec AdminMFARecoveryIssueIntentSpec
}

// NewAdminMFARecoveryIssueIntent freezes the exact separate issuance intent.
// It performs no IO, approves no actor or channel, and issues no capability.
func NewAdminMFARecoveryIssueIntent(spec AdminMFARecoveryIssueIntentSpec) (AdminMFARecoveryIssueIntent, error) {
	intent := AdminMFARecoveryIssueIntent{spec: spec}
	if err := intent.Validate(); err != nil {
		return AdminMFARecoveryIssueIntent{}, err
	}
	intent.spec.TenantID = identity.TenantID(strings.Clone(string(spec.TenantID)))
	intent.spec.UserID = identity.UserID(strings.Clone(string(spec.UserID)))
	intent.spec.AdministratorID = identity.ActorID(strings.Clone(string(spec.AdministratorID)))
	intent.spec.ApproverID = identity.ActorID(strings.Clone(string(spec.ApproverID)))
	intent.spec.ResetCommandID = identity.CommandID(strings.Clone(string(spec.ResetCommandID)))
	intent.spec.ResetCascadeID = identity.CascadeID(strings.Clone(string(spec.ResetCascadeID)))
	intent.spec.IdentifierID = identity.IdentifierID(strings.Clone(string(spec.IdentifierID)))
	intent.spec.Reason = strings.Clone(spec.Reason)
	return intent, nil
}

// Spec returns a caller-owned snapshot, not an approval or committed result.
func (i AdminMFARecoveryIssueIntent) Spec() AdminMFARecoveryIssueIntentSpec { return i.spec }

// Validate checks immutable structure only. It cannot establish reset commit,
// current identifier verification, actor freshness or independent approval.
func (i AdminMFARecoveryIssueIntent) Validate() error {
	s := i.spec
	bad := func() error { return identity.InvalidInputError{Field: "admin_mfa_recovery_issue"} }
	for _, id := range []string{string(s.TenantID), string(s.UserID), string(s.AdministratorID), string(s.ApproverID), string(s.IdentifierID)} {
		if _, err := identity.ParseIdentifierID(id); err != nil {
			return bad()
		}
	}
	if s.AdministratorID == s.ApproverID || s.ApproverID == identity.ActorID(s.UserID) {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(s.ResetCommandID)); err != nil {
		return bad()
	}
	if _, err := identity.ParseCascadeID(string(s.ResetCascadeID)); err != nil {
		return bad()
	}
	// The required reset increments an existing nonzero factor authority;
	// generation 1 therefore cannot identify its post-reset authority.
	if s.ResetFactorAuthorityVersion < 2 || s.ResetCascadeGeneration == 0 {
		return bad()
	}
	if s.IdentifierKind != identity.IdentifierEmail && s.IdentifierKind != identity.IdentifierPhone {
		return bad()
	}
	if s.IdentifierVersion == 0 || s.VerificationVersion == 0 || !validAdminMFAResetReason(s.Reason) {
		return bad()
	}
	return nil
}

// A private DTO keeps normal JSON/text export forbidden. Field order, spelling,
// version and operation define the issuance-only canonical digest encoding.
type adminMFARecoveryIssueCanonicalIntent struct {
	Version                     uint8
	Operation                   string
	Tenant                      string
	TargetUser                  string
	Administrator               string
	Approver                    string
	ResetCommand                string
	ResetFactorAuthorityVersion uint64
	ResetCascade                string
	ResetCascadeGeneration      uint64
	IdentifierKind              string
	Identifier                  string
	IdentifierVersion           uint64
	VerificationVersion         uint64
	Reason                      string
}

// Digest explicitly binds every issuance field, including the sensitive reason,
// in its own versioned domain. It is not approval, a proof of reset commit, or
// permission to deliver a capability. Temporary canonical bytes are cleared;
// ordinary formatting, logging and JSON/text export stay redacted or forbidden.
func (i AdminMFARecoveryIssueIntent) Digest() ([32]byte, error) {
	if err := i.Validate(); err != nil {
		return [32]byte{}, err
	}
	s := i.spec
	wire, err := json.Marshal(adminMFARecoveryIssueCanonicalIntent{
		Version:                     1,
		Operation:                   "identity.admin.mfa-recovery-issue",
		Tenant:                      string(s.TenantID),
		TargetUser:                  string(s.UserID),
		Administrator:               string(s.AdministratorID),
		Approver:                    string(s.ApproverID),
		ResetCommand:                string(s.ResetCommandID),
		ResetFactorAuthorityVersion: s.ResetFactorAuthorityVersion,
		ResetCascade:                string(s.ResetCascadeID),
		ResetCascadeGeneration:      s.ResetCascadeGeneration,
		IdentifierKind:              string(s.IdentifierKind),
		Identifier:                  string(s.IdentifierID),
		IdentifierVersion:           s.IdentifierVersion,
		VerificationVersion:         s.VerificationVersion,
		Reason:                      s.Reason,
	})
	if err != nil {
		return [32]byte{}, identity.InvalidInputError{Field: "admin_mfa_recovery_issue"}
	}
	defer clear(wire)
	return sha256.Sum256(wire), nil
}

const adminMFARecoveryIssueApprovalPrefix = "mfa-recovery-issue-approval.v1."

// AdminMFARecoveryIssueApprovalReference is an opaque issuance-only native
// locator, not authentication, a portable approval token or a granted proof.
// Only protected native lookup can establish its independently captured exact
// issuance intent, original actors, freshness cutoff and current authority.
// Reset approvals must never substitute. Zero denies.
type AdminMFARecoveryIssueApprovalReference struct{ recordID identity.CommandID }

// ParseAdminMFARecoveryIssueApprovalReference accepts exactly
// "mfa-recovery-issue-approval.v1." followed by a canonical nonzero record ID.
// The purpose tag separates locator syntax, not authority: anyone can parse or
// manufacture a locator. Native lookup must still deny a missing, reset-scoped,
// mismatched, expired or other-command approval. This function issues no approval.
func ParseAdminMFARecoveryIssueApprovalReference(raw string) (AdminMFARecoveryIssueApprovalReference, error) {
	bad := func() (AdminMFARecoveryIssueApprovalReference, error) {
		return AdminMFARecoveryIssueApprovalReference{}, identity.InvalidInputError{Field: "admin_mfa_recovery_issue_approval_reference"}
	}
	if !strings.HasPrefix(raw, adminMFARecoveryIssueApprovalPrefix) {
		return bad()
	}
	id, err := identity.ParseCommandID(strings.TrimPrefix(raw, adminMFARecoveryIssueApprovalPrefix))
	if err != nil {
		return bad()
	}
	return AdminMFARecoveryIssueApprovalReference{recordID: identity.CommandID(strings.Clone(string(id)))}, nil
}

// ID exposes only the exact locator for trusted purpose-specific native lookup.
func (r AdminMFARecoveryIssueApprovalReference) ID() identity.CommandID { return r.recordID }

// Validate checks locator syntax only. Missing native state must fail closed.
func (r AdminMFARecoveryIssueApprovalReference) Validate() error {
	if _, err := identity.ParseCommandID(string(r.recordID)); err != nil {
		return identity.InvalidInputError{Field: "admin_mfa_recovery_issue_approval_reference"}
	}
	return nil
}

// Format prevents diagnostics from traversing sensitive issuance intent.
func (AdminMFARecoveryIssueIntentSpec) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFARecoveryIssueIntentSpec(redacted)"))
}

// MarshalJSON refuses implicit intent export.
func (AdminMFARecoveryIssueIntentSpec) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText refuses implicit text/map-key export.
func (AdminMFARecoveryIssueIntentSpec) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue exposes only a fixed marker.
func (AdminMFARecoveryIssueIntentSpec) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFARecoveryIssueIntentSpec(redacted)")
}

// Format prevents diagnostics from traversing retained intent.
func (AdminMFARecoveryIssueIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFARecoveryIssueIntent(redacted)"))
}

// MarshalJSON refuses implicit intent export.
func (AdminMFARecoveryIssueIntent) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText refuses implicit text/map-key export.
func (AdminMFARecoveryIssueIntent) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue exposes only a fixed marker.
func (AdminMFARecoveryIssueIntent) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFARecoveryIssueIntent(redacted)")
}

// Format prevents diagnostics from traversing the original approval locator.
func (AdminMFARecoveryIssueApprovalReference) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfa.AdminMFARecoveryIssueApprovalReference(redacted)"))
}

// MarshalJSON refuses implicit approval-reference export.
func (AdminMFARecoveryIssueApprovalReference) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText refuses implicit text/map-key export.
func (AdminMFARecoveryIssueApprovalReference) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue exposes only a fixed marker.
func (AdminMFARecoveryIssueApprovalReference) LogValue() slog.Value {
	return slog.StringValue("mfa.AdminMFARecoveryIssueApprovalReference(redacted)")
}

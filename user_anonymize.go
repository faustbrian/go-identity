package identity

import (
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
)

const (
	// UserAnonymizeOperation is the administrative user anonymization request.
	UserAnonymizeOperation = "identity.user.anonymize"
	// UserAnonymizeSchema identifies the version-one command and receipt.
	UserAnonymizeSchema = "identity.user.anonymize.v1"
	// UserAnonymizeManifestVersion identifies the immutable cleanup owner set.
	UserAnonymizeManifestVersion = "identity-lifecycle-consumers-v1"
)

// UserAnonymizeCommandSpec freezes the user, security, privacy and legal-hold
// versions the caller observed. RetentionPolicyVersion selects the configured
// retention rules; it cannot change the authoritative hold. The manifest
// digest binds the exact required consumer IDs and their configured contract
// versions and fingerprints, not whether any consumer is online. Native
// admission must check current authority, legal hold and all expected versions.
type UserAnonymizeCommandSpec struct {
	Binding                  CommandBinding
	ExpectedUserVersion      uint64
	ExpectedAuthorityVersion uint64
	ExpectedPrivacyEpoch     uint64
	ExpectedLegalHoldVersion uint64
	RetentionPolicyVersion   uint64
	Reason                   PolicyReason
	ConsumerManifestSHA256   [32]byte
}

// NewUserAnonymizeCommand validates and copies structural intent. It does not
// authenticate the human administrator, apply an effect or grant authorization.
func NewUserAnonymizeCommand(spec UserAnonymizeCommandSpec) (Command, error) {
	if !validUserAnonymizeBinding(spec.Binding) || !canAdvanceAnonymizeVersion(spec.ExpectedUserVersion) ||
		!canAdvanceAnonymizeVersion(spec.ExpectedAuthorityVersion) || !canAdvanceAnonymizeVersion(spec.ExpectedPrivacyEpoch) ||
		spec.ExpectedLegalHoldVersion == 0 || spec.RetentionPolicyVersion == 0 ||
		!validStatusReason(string(spec.Reason)) || spec.ConsumerManifestSHA256 == ([32]byte{}) {
		return Command{}, InvalidInputError{Field: "user_anonymize"}
	}
	return Command{userAnonymize: &spec}, nil
}

// UserAnonymize reads the exact structural variant, not authority to execute it.
func (c Command) UserAnonymize() (UserAnonymizeCommandSpec, bool) {
	if c.userAnonymize == nil {
		return UserAnonymizeCommandSpec{}, false
	}
	// Command is opaque; a valid constructor starts with exactly one variant.
	spec := *c.userAnonymize
	c.userAnonymize = nil
	if c != (Command{}) {
		return UserAnonymizeCommandSpec{}, false
	}
	return spec, true
}

// Format withholds the command's target, actor and legal-hold correlation.
func (UserAnonymizeCommandSpec) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.UserAnonymizeCommandSpec(redacted)")
}

// UserAnonymizeConsumers returns an owned copy of the exact ordered
// anonymization consumer set. This is not the self-delete or suspend set.
// Admission must not drop an owner because the consumer is unavailable.
func UserAnonymizeConsumers() []string {
	return []string{
		"identity/session", "identity/session/valkey", "identity/password", "identity/email",
		"identity/phone", "identity/otp", "identity/mfa", "webauthn", "passkey",
		"identity/oauth", "identity/oauth/onetap", "identity/oauth/proxy", "identity/apikey",
		"identity/apikey/valkey", "identity/impersonation", "identity/i18n", "organization",
		"sso", "scim", "scim/organization", "oauth-server", "oauth-server/oidc", "identity/risk",
		"identity/delivery", "authorization", "authorization/valkey", "capability/postgres", "audit",
	}
}

// UserAnonymizeReceipt is original committed pending admission. Its recorded
// hold and epoch values are historical, not a current authorization or a
// decision to remove held data. Administrative cleanup must independently
// reconcile every required consumer before reporting terminal anonymization.
type UserAnonymizeReceipt struct {
	PreviousUserVersion      uint64
	UserVersion              uint64
	PreviousAuthorityVersion uint64
	AuthorityVersion         uint64
	PreviousPrivacyEpoch     uint64
	PrivacyEpoch             uint64
	LegalHold                bool
	LegalHoldVersion         uint64
	RetentionPolicyVersion   uint64
	ConsumerManifestSHA256   [32]byte
	CascadeID                CascadeID
	Generation               uint64
	Status                   RevocationStatus
	ManifestVersion          string
}

func validUserAnonymizeBinding(b CommandBinding) bool {
	_, idOK := decodeID(string(b.CommandID))
	return idOK && b.OperationID == UserAnonymizeOperation && b.SchemaID == UserAnonymizeSchema && b.SchemaVersion == 1 &&
		b.ActorKind == authorization.SubjectUser && b.AnonymousFlowID == "" && b.RecordID == "" && b.LinkMode == 0 &&
		validDirectoryID(string(b.TenantID)) && validDirectoryID(string(b.UserID)) && validDirectoryID(string(b.ActorID)) &&
		validDirectoryID(b.PolicyID) && b.PolicyVersion > 0 && validDirectoryID(b.CorrelationID)
}

func validUserAnonymizeResult(r CommandResult) bool {
	if !validUserAnonymizeBinding(r.Binding) {
		return false
	}
	p := r.UserAnonymize
	switch r.Outcome {
	case CommitOutcomeCommitted:
		if p == nil || !validDirectoryID(r.AuditEventID) || !validUserAnonymizePending(*p) {
			return false
		}
		r.AuditEventID = ""
	case CommitOutcomeNotCommitted, CommitOutcomeUnknown, CommitOutcomeConflict:
		if p != nil {
			return false
		}
	case CommitOutcomeInProgress:
		if p != nil || r.RetryAfter <= 0 || r.RetryAfter > time.Minute {
			return false
		}
		r.RetryAfter = 0
	default:
		return false
	}
	// Everything other than the exact pending receipt or retry metadata is
	// forbidden, including a user projection or another command's receipt.
	r.Binding = CommandBinding{}
	r.Outcome = CommitOutcomeInvalid
	r.UserAnonymize = nil
	return r == (CommandResult{})
}

func validUserAnonymizePending(r UserAnonymizeReceipt) bool {
	_, err := ParseCascadeID(string(r.CascadeID))
	return err == nil && r.Generation == 1 && r.ManifestVersion == UserAnonymizeManifestVersion && r.Status == RevocationPending &&
		canAdvanceAnonymizeVersion(r.PreviousUserVersion) && r.UserVersion == r.PreviousUserVersion+1 &&
		canAdvanceAnonymizeVersion(r.PreviousAuthorityVersion) && r.AuthorityVersion == r.PreviousAuthorityVersion+1 &&
		canAdvanceAnonymizeVersion(r.PreviousPrivacyEpoch) && r.PrivacyEpoch == r.PreviousPrivacyEpoch+1 &&
		r.LegalHoldVersion > 0 && r.RetentionPolicyVersion > 0 && r.ConsumerManifestSHA256 != ([32]byte{})
}

func canAdvanceAnonymizeVersion(v uint64) bool { return v > 0 && v < ^uint64(0) }

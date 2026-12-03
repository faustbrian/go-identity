package postgres

import (
	"encoding/hex"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

const (
	privacyDownloadIssuanceID      = "identity.privacy-export.download-capability-issue"
	privacyDownloadIssuanceProfile = "identity-privacy-download-issuance-v1"
	privacyDownloadIssuanceAudit   = "identity.privacy_export.issue_download_capability"
	privacyDownloadPurpose         = "identity.privacy-export.download"
)

// PrivacyExportDownloadIssuanceOperation names the closed native command
// that rotates a single-use grant without changing the publication generation.
func PrivacyExportDownloadIssuanceOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/postgres", OperationID: privacyDownloadIssuanceID,
		SchemaID: privacyDownloadIssuanceID + ".native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
}

// PrivacyExportDownloadIssuanceDescriptor names the exact session-side native
// participant. Registration alone grants no freshness or issuance authority.
func PrivacyExportDownloadIssuanceDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.privacy_export.download_issuance", Version: 1}
}

func privacyDownloadIssuanceBinding(b identity.CommandBinding) bool {
	return privacyDownloadBinding(b, PrivacyExportDownloadIssuanceOperation())
}

func privacyDownloadBinding(b identity.CommandBinding, operation identity.FeatureOperation) bool {
	if b.ValidateFor(operation) != nil || b.ActorKind != authorization.SubjectUser ||
		string(b.ActorID) != string(b.UserID) || b.AnonymousFlowID != "" {
		return false
	}
	_, tenantErr := identity.ParseSubjectID(string(b.TenantID))
	_, subjectErr := identity.ParseSubjectID(string(b.UserID))
	_, exportErr := identity.ParsePrivacyExportJobID(b.RecordID)
	return tenantErr == nil && subjectErr == nil && exportErr == nil
}

func privacyDownloadIssuanceSelected(f *FeatureRegistration) bool {
	return f != nil && f.Operation == PrivacyExportDownloadIssuanceOperation()
}

func validPrivacyDownloadIssuanceBase(b identity.CommandBinding, p CommandPlan) bool {
	return privacyDownloadIssuanceBinding(b) && privacyDownloadIssuanceSelected(p.Feature) &&
		p.Feature.Contributor == PrivacyExportDownloadIssuanceDescriptor() && p.Capability == nil &&
		validPrivacyDownloadAuditOnlyShape(p, privacyDownloadIssuanceAudit)
}

func validPrivacyDownloadAuditOnlyShape(p CommandPlan, action string) bool {
	return p.PrivacyExportDownloadGeneration != 0 && validPrivacyExportProtectedAudit(p, action)
}

func validPrivacyExportProtectedAudit(p CommandPlan, action string) bool {
	return p.SubjectType == "privacy_export" && p.Lifecycle == nil && len(p.Audits) == 1 &&
		p.Audits[0].EventType == action && p.Audits[0].RetentionClass == "protected" && p.Audits[0].EventIndex == 0 &&
		p.Audits[0].Required && p.SCIMBulkDenial == 0 && p.SCIMUserUpdate == nil && p.APIKeyVerification == nil &&
		p.OrganizationInvitationOrigin == nil && p.MFACompletion == nil && p.MFAContinuation == nil && p.MagicLinkRegistration == nil &&
		p.PasskeyRegistration == nil && !p.SignupAcceptance && !p.SignupCaptchaRequired && !p.MagicLinkRequestAcceptance &&
		p.IdentifierAdmission == nil && p.Delivery == nil && p.AccountLinkState == nil && p.OTP == nil &&
		p.RiskEvidence == nil && p.CaptchaEvidence == nil && p.CommandCounters == nil && !p.CaptchaReplayReservation
}

func validPrivacyDownloadIssuancePlan(b identity.CommandBinding, p CommandPlan) bool {
	i := p.CapabilityIssuance
	return validPrivacyDownloadIssuanceBase(b, p) && validCapabilityIssuancePlan(i) && len(i.Grants) == 1 && i.Grants[0].Purpose == privacyDownloadPurpose &&
		i.RegistrationUserID == "" && i.ResetRecipientUserID == "" && i.MagicLinkRecipientUserID == "" && i.MFAContinuationUserID == ""
}

// Match the issuer's authenticated projection against current primary
// evidence, rather than treating the signed artifact fields as selectors.
// The session-side owner also compares the exact original session and origin.
func matchesReadyPrivacyDownloadGrant(ready readyPrivacyDownloadArtifact, p capability.Payload) bool {
	if !ready.manifest.Valid() || ready.generation == 0 || p.Operation != privacyDownloadPurpose ||
		p.Bearer || p.MaxUses != 1 || len(p.Audiences) != 1 || len(p.Caveats) != 9 ||
		!p.IssuedAt.Equal(p.NotBefore) || ready.checkedAt.Before(p.NotBefore) || !ready.checkedAt.Before(p.ExpiresAt) {
		return false
	}
	m := ready.manifest.Record()
	return p.Resource == string(m.ExportID) && p.Tenant == string(m.TenantID) && p.Subject == string(m.SubjectID) &&
		!p.IssuedAt.Before(time.UnixMicro(m.CreatedAtMicroseconds)) &&
		!p.ExpiresAt.After(time.UnixMicro(m.ExpiresAtMicroseconds)) &&
		p.Caveats["publication_generation"] == strconv.FormatUint(ready.generation, 10) &&
		p.Caveats["privacy_epoch"] == strconv.FormatUint(m.PrivacyEpoch, 10) &&
		p.Caveats["artifact_expires_us"] == strconv.FormatInt(m.ExpiresAtMicroseconds, 10) &&
		p.Caveats["manifest_digest"] == hex.EncodeToString(m.Digest[:]) &&
		p.Caveats["snapshot_digest"] == hex.EncodeToString(m.SnapshotDigest[:]) &&
		p.Caveats["archive_digest"] == hex.EncodeToString(m.ArchiveDigest[:])
}

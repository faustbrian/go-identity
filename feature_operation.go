package identity

import "github.com/faustbrian/go-authorization/v3"

// FeatureRecordRequirement fixes whether an operation has one exact record
// target. It is a schema decision, not inferred from submitted input. Zero and
// unknown values are invalid; feature operations never borrow account LinkMode.
type FeatureRecordRequirement uint8

const (
	// FeatureRecordOmitted requires an empty CommandBinding.RecordID.
	FeatureRecordOmitted FeatureRecordRequirement = iota + 1
	// FeatureRecordRequired requires a valid exact CommandBinding.RecordID.
	FeatureRecordRequired
)

// FeatureSubjectRequirement fixes an operation's target identity namespace at
// trusted composition. The default preserves existing user-targeted schemas.
// Anonymous-flow and record-only targeting never substitute a value for UserID.
// Neither selection grants execution or recovery authority.
type FeatureSubjectRequirement uint8

const (
	// FeatureSubjectUser requires UserID and forbids AnonymousFlowID.
	FeatureSubjectUser FeatureSubjectRequirement = iota
	// FeatureSubjectAnonymousFlow requires AnonymousFlowID and an empty UserID.
	// The actor remains a separately verified user, API key or service account.
	FeatureSubjectAnonymousFlow
	// FeatureSubjectRecord targets an exact RecordID with a separate service
	// account and no UserID or AnonymousFlowID. Only exact registered SSO
	// source-pass and CAPTCHA site-disable operations support this subject.
	FeatureSubjectRecord
)

const (
	ssoDirectorySourcePassFinishID      = "identity.sso.directory-sync.finish-source-pass"
	ssoDirectorySourcePassFinishSchema  = "sso-directory-sync-source-pass-finish-v1"
	ssoDirectorySourcePassAdvanceID     = "identity.sso.directory-sync.advance-source-pass"
	ssoDirectorySourcePassAdvanceSchema = "sso-directory-sync-source-pass-advance-v1"
)

// SSODirectorySyncSourcePassFinishOperation identifies the native transition of
// an existing SSO directory synchronization generation. The generation is the
// subject, independently of the human who started it. This descriptor does not
// authenticate the service account or establish completion or source custody.
func SSODirectorySyncSourcePassFinishOperation() FeatureOperation {
	return FeatureOperation{
		Owner: "sso", OperationID: ssoDirectorySourcePassFinishID,
		SchemaID: ssoDirectorySourcePassFinishSchema, SchemaVersion: 1,
		RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord,
	}
}

// SSODirectorySyncSourcePassAdvanceOperation identifies a nonterminal page
// advancement of an existing SSO directory synchronization generation. Its
// subject is the exact generation, not the initiating user. The native owner
// must establish page custody and current service authority; this descriptor
// neither grants that authority nor declares effects or source completion.
func SSODirectorySyncSourcePassAdvanceOperation() FeatureOperation {
	return FeatureOperation{
		Owner: "sso", OperationID: ssoDirectorySourcePassAdvanceID,
		SchemaID: ssoDirectorySourcePassAdvanceSchema, SchemaVersion: 1,
		RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord,
	}
}

// FeatureVersionPolicy fixes a record's version transition at trusted schema
// composition. It is not selected by request data or a stored source snapshot.
type FeatureVersionPolicy uint8

const (
	// FeatureVersionSequential preserves creation at 0 -> 1 and one-step updates.
	FeatureVersionSequential FeatureVersionPolicy = iota
	// FeatureVersionSnapshotImport preserves a positive source version only
	// when no local record exists. The native owner must fence that absence;
	// this policy cannot perform an update or establish source authority.
	FeatureVersionSnapshotImport
	// FeatureVersionSequentialOrUnchanged admits a positive unchanged record
	// version or a sequential transition, including creation at 0 -> 1. The
	// native owner must fence actual no-op/current state; this grants no write
	// authority. Only record-targeted operations may select this policy.
	FeatureVersionSequentialOrUnchanged
	// FeatureVersionUnchanged admits only a positive unchanged record version:
	// the operation records a step against an existing record without
	// advancing it. The native owner must fence the record's current version;
	// this grants no write authority. Only record-targeted operations may
	// select this policy.
	FeatureVersionUnchanged
)

// FeatureOperation identifies one storage-neutral feature-owned operation.
// Trusted composition supplies a compile-time descriptor, never request data.
// Owner is a canonical lowercase slash-separated module label; OperationID is
// a lowercase dot-separated operation name (each segment starts with a letter,
// ends with a letter/digit and otherwise allows letters, digits and hyphens).
// Both are bounded to 128 bytes. SchemaID follows existing safe directory-ID
// rules; SchemaVersion is positive. The record requirement is explicit.
// Descriptors are scalar values: freeze them at composition and do not mutate
// one concurrently with validation. Validation performs no I/O, registration,
// authorization or command execution. Kernel-owned operations are excluded.
type FeatureOperation struct {
	Owner             string
	OperationID       string
	SchemaID          string
	SchemaVersion     uint32
	RecordRequirement FeatureRecordRequirement
	// SubjectRequirement is frozen schema policy, not selected by request data.
	// Zero retains the original user-only contract and serialized shape.
	SubjectRequirement FeatureSubjectRequirement `json:",omitempty"`
	// VersionPolicy defaults to the existing sequential contract and omitted
	// serialized shape. Nondefault policies require a record-targeted operation.
	VersionPolicy FeatureVersionPolicy `json:",omitempty"`
}

// Validate checks structural descriptor identity, not ownership authenticity.
// The owning feature adapter must validate its full typed command and selected
// policy; the coordinator must match the exact immutable registered descriptor
// before admission. Names alone never enable an execution phase. Invalid input
// returns a redacted InvalidInputError; zero is invalid.
func (d FeatureOperation) Validate() error {
	if !validFeatureName(d.Owner, '/') || d.Owner == "identity" || !validFeatureName(d.OperationID, '.') || kernelOperationID(d.OperationID) || !validDirectoryID(d.SchemaID) || d.SchemaVersion == 0 || (d.RecordRequirement != FeatureRecordOmitted && d.RecordRequirement != FeatureRecordRequired) || d.SubjectRequirement > FeatureSubjectRecord || d.VersionPolicy > FeatureVersionUnchanged || d.VersionPolicy != FeatureVersionSequential && d.RecordRequirement != FeatureRecordRequired {
		return InvalidInputError{Field: "feature_operation"}
	}
	scimNative, scimClaimed := scimOrganizationDeletionOperation(d)
	claimsRecordOperation := d.SubjectRequirement == FeatureSubjectRecord || scimClaimed ||
		d.OperationID == TenantDisableOperation().OperationID || d.SchemaID == TenantDisableOperation().SchemaID ||
		d.OperationID == TenantRestoreOperation().OperationID || d.SchemaID == TenantRestoreOperation().SchemaID ||
		d.OperationID == RiskPolicyChangeOperation().OperationID || d.SchemaID == RiskPolicyChangeOperation().SchemaID ||
		d.OperationID == HIBPConfigurationChangeOperation().OperationID || d.SchemaID == HIBPConfigurationChangeOperation().SchemaID ||
		d.OperationID == HIBPCacheResetOperation().OperationID || d.SchemaID == HIBPCacheResetOperation().SchemaID ||
		d.OperationID == CaptchaSiteSecretRotateOperation().OperationID || d.SchemaID == CaptchaSiteSecretRotateOperation().SchemaID ||
		d.OperationID == CaptchaSiteConfigurationChangeOperation().OperationID || d.SchemaID == CaptchaSiteConfigurationChangeOperation().SchemaID ||
		d.OperationID == CaptchaSiteDisableOperation().OperationID || d.SchemaID == CaptchaSiteDisableOperation().SchemaID ||
		d.OperationID == ssoDirectorySourcePassFinishID || d.SchemaID == ssoDirectorySourcePassFinishSchema ||
		d.OperationID == ssoDirectorySourcePassAdvanceID || d.SchemaID == ssoDirectorySourcePassAdvanceSchema ||
		d.OperationID == OrganizationDeletionCloseOperation().OperationID || d.SchemaID == OrganizationDeletionCloseOperation().SchemaID ||
		d.OperationID == UserAnonymizeSettleOperation().OperationID || d.SchemaID == UserAnonymizeSettleOperation().SchemaID ||
		d.OperationID == SSOSCIMDeletionOrganizationDeletionOperation().OperationID || d.SchemaID == SSOSCIMDeletionOrganizationDeletionOperation().SchemaID ||
		d.OperationID == SSODirectoryGenerationCloseOrganizationDeletionOperation().OperationID || d.SchemaID == SSODirectoryGenerationCloseOrganizationDeletionOperation().SchemaID
	nativeRecordOperation := d == TenantDisableOperation() || d == TenantRestoreOperation() || d == SSODirectorySyncSourcePassFinishOperation() || d == SSODirectorySyncSourcePassAdvanceOperation() || d == CaptchaSiteDisableOperation() || d == CaptchaSiteConfigurationChangeOperation() || d == CaptchaSiteSecretRotateOperation() || d == HIBPCacheResetOperation() || d == HIBPConfigurationChangeOperation() || d == RiskPolicyChangeOperation() || d == OrganizationDeletionCloseOperation() || d == UserAnonymizeSettleOperation() || d == SSOSCIMDeletionOrganizationDeletionOperation() || d == SSODirectoryGenerationCloseOrganizationDeletionOperation() || scimNative
	if claimsRecordOperation && !nativeRecordOperation {
		return InvalidInputError{Field: "feature_operation"}
	}
	return nil
}

// ValidateRecordVersions checks the selected structural transition, not a
// commit, existing record, authentication or import authority. Native owners
// must bind the exact descriptor and fence actual prior state in the mutation.
// Sequential declarations retain their existing overflow rule. Snapshot import
// admits only absent-local 0 -> positive source versions, including full width;
// it never permits overwriting an existing record or resetting a version.
// Sequential-or-unchanged additionally admits positive equal versions, even at
// maximum width; zero -> zero, jumps and overflowing successors remain invalid.
func (d FeatureOperation) ValidateRecordVersions(before, after uint64) error {
	if err := d.Validate(); err != nil {
		return err
	}
	if d.SubjectRequirement == FeatureSubjectRecord && before == 0 {
		return InvalidInputError{Field: "feature_record_versions"}
	}
	valid := before == 0 && after == 0
	if d.RecordRequirement == FeatureRecordRequired {
		if d.VersionPolicy == FeatureVersionSnapshotImport {
			valid = before == 0 && after > 0
		} else if d.VersionPolicy == FeatureVersionUnchanged {
			valid = before > 0 && after == before
		} else {
			valid = before < ^uint64(0) && after == before+1
			if d.VersionPolicy == FeatureVersionSequentialOrUnchanged && before > 0 && after == before {
				valid = true
			}
		}
	}
	if !valid {
		return InvalidInputError{Field: "feature_record_versions"}
	}
	return nil
}

// ValidateFor checks every common scope field against one exact feature schema.
// It preserves canonical command identity, safe directory IDs, actual upstream
// actor kinds and positive policy versions. Required targets cannot be omitted;
// record-free operations cannot carry one. LinkMode must be zero. Descriptor
// ownership and policy must come from trusted composition, not this input.
// This is structural validation, not authentication, authorization, current
// authority, registration, a fingerprint or a transaction. Existing kernel
// Kernel Command constructors and kernel receipts remain separate closed
// variants. Feature receipts require their explicit Feature branch. Zero is invalid;
// invalid input returns redacted InvalidInputError. No I/O or callbacks run.
func (b CommandBinding) ValidateFor(d FeatureOperation) error {
	_, validID := decodeID(string(b.CommandID))
	if d.Validate() != nil || !validID || !validDirectoryID(string(b.TenantID)) || !validFeatureSubject(b, d) || !validDirectoryID(string(b.ActorID)) || !featureActorKind(b.ActorKind) || b.OperationID != d.OperationID || !validDirectoryID(b.PolicyID) || b.PolicyVersion == 0 || b.SchemaID != d.SchemaID || b.SchemaVersion != d.SchemaVersion || !validDirectoryID(b.CorrelationID) || b.LinkMode != 0 || (d.RecordRequirement == FeatureRecordOmitted && b.RecordID != "") || (d.RecordRequirement == FeatureRecordRequired && !validDirectoryID(b.RecordID)) {
		return InvalidInputError{Field: "feature_command_binding"}
	}
	return nil
}

func validFeatureSubject(b CommandBinding, d FeatureOperation) bool {
	if d.SubjectRequirement == FeatureSubjectRecord {
		return b.UserID == "" && b.AnonymousFlowID == "" && b.ActorKind == authorization.SubjectServiceAccount
	}
	if d.SubjectRequirement == FeatureSubjectAnonymousFlow {
		return b.UserID == "" && validDirectoryID(b.AnonymousFlowID)
	}
	return b.AnonymousFlowID == "" && validDirectoryID(string(b.UserID))
}

func featureActorKind(kind authorization.SubjectKind) bool {
	return kind == authorization.SubjectUser || kind == authorization.SubjectAPIKey || kind == authorization.SubjectServiceAccount
}

func validFeatureName(s string, separator byte) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	start := true
	for i := range len(s) {
		b := s[i]
		if b == separator {
			if start || i == 0 || s[i-1] == '-' {
				return false
			}
			start = true
			continue
		}
		if start {
			if b < 'a' || b > 'z' {
				return false
			}
			start = false
		} else if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
			return false
		}
	}
	return !start && s[len(s)-1] != '-'
}

func kernelOperationID(op string) bool {
	if op == DeletionRequestOperation || op == DeletionConfirmOperation {
		return true
	}
	return op == "identity.user.create" || op == "identity.user.update-admin" || op == "identity.profile.update" || op == "identity.account.unlink" || op == "identity.account.link-token" || op == privacyExportRequestOperation || op == DirectoryUserImportOperation || op == GlobalAuthorityAdvanceOperation || op == UserAnonymizeOperation || statusTarget(op).Valid() || identifierAction(op) != 0
}

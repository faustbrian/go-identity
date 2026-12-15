package postgres

import (
	"crypto/sha256"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	scimManagedReconcileDryRunID      = "identity.scim.connection-reconcile"
	scimManagedReconcileDryRunProfile = "identity-scim-managed-reconcile-dry-run-v1"
	scimManagedReconcileSubject       = "scim_connection"
)

// SCIMManagedReconcileDryRunRegistration identifies the exact native
// connection dry-run participant and its unchanged-version receipt. The
// registration does not authorize applying repairs or selecting an owner.
func SCIMManagedReconcileDryRunRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-reconcile", Version: 1},
		Operation: identity.FeatureOperation{Owner: "scim", OperationID: scimManagedReconcileDryRunID,
			SchemaID: scimManagedReconcileDryRunID + ".managed-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}
}

func scimManagedReconcileClaimed(operation, schema string) bool {
	return operation == scimManagedReconcileDryRunID || schema == SCIMManagedReconcileDryRunRegistration().Operation.SchemaID
}

func scimManagedReconcileDryRunSelected(f *FeatureRegistration) bool {
	return f != nil && *f == SCIMManagedReconcileDryRunRegistration()
}

func validSCIMManagedReconcileDryRunBinding(b identity.CommandBinding) bool {
	if b.ValidateFor(SCIMManagedReconcileDryRunRegistration().Operation) != nil ||
		b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) {
		return false
	}
	for _, value := range [...]string{string(b.TenantID), string(b.UserID), b.RecordID} {
		if _, err := identity.ParseSubjectID(value); err != nil {
			return false
		}
	}
	return true
}

func validSCIMManagedReconcileDryRunPlan(b identity.CommandBinding, p CommandPlan) bool {
	if !validSCIMManagedReconcileDryRunBinding(b) || !scimManagedReconcileDryRunSelected(p.Feature) ||
		p.SCIMReconcileDryRunVersion == 0 || p.SubjectType != scimManagedReconcileSubject || len(p.Audits) != 1 ||
		p.Lifecycle != nil || p.Delivery != nil || p.Capability != nil || p.CapabilityIssuance != nil || p.AccountLinkState != nil ||
		p.SSOBreakGlassPolicyVersion != 0 || p.SSOBreakGlassConsumption != nil || p.PrivacyExportDownloadGeneration != 0 ||
		p.PrivacyExportCancellationVersion != 0 || p.SCIMBulkDenial != 0 || p.SCIMUserUpdate != nil || p.APIKeyVerification != nil ||
		p.OrganizationInvitationOrigin != nil || p.MFACompletion != nil || p.MFAContinuation != nil ||
		p.MagicLinkRegistration != nil || p.PasskeyRegistration != nil || p.IdentifierAdmission != nil || p.OTP != nil ||
		p.RiskEvidence != nil || p.CaptchaEvidence != nil || p.CommandCounters != nil || p.CaptchaReplayReservation ||
		p.SignupAcceptance || p.SignupCaptchaRequired || p.MagicLinkRequestAcceptance || p.PhoneSignupRequestAcceptance {
		return false
	}
	a := p.Audits[0]
	digest := securityAuditScopeDigest(b, &p.Feature.Operation, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	if a.EventType != scimManagedReconcileDryRunID || a.EventIndex != 0 || !a.Required || a.RetentionClass != "protected" || a.BindingDigest != digest {
		return false
	}
	if len(p.Contributors) != 3 {
		return false
	}
	var domain, owner, auditor bool
	for _, contributor := range p.Contributors {
		switch contributor {
		case ContributorDescriptor{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1}:
			domain = true
		case p.Feature.Contributor:
			owner = true
		case ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}:
			auditor = true
		}
	}
	return domain && owner && auditor
}

func validSCIMManagedReconcileDryRunCommand(command identity.Command, p CommandPlan) bool {
	f, ok := command.Feature()
	if !ok || f.Operation != SCIMManagedReconcileDryRunRegistration().Operation ||
		!validSCIMManagedReconcileDryRunPlan(f.Binding, p) || len(f.Fields) != 10 {
		return false
	}
	var cursor [32]byte
	var cursorBytes uint64
	for _, field := range f.Fields {
		v := field.Value
		var valid bool
		switch field.Name {
		case "organization":
			_, err := identity.ParseSubjectID(v.Text)
			valid = v.Kind == identity.FeatureText && err == nil
		case "connection":
			valid = v.Kind == identity.FeatureText && v.Text == f.Binding.RecordID
		case "expected-version":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 == p.SCIMReconcileDryRunVersion
		case "mode":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 == 1
		case "cursor":
			valid = v.Kind == identity.FeatureBytes && len(v.Bytes) == len(cursor)
			if valid {
				copy(cursor[:], v.Bytes)
			}
		case "cursor-bytes":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 <= 512
			cursorBytes = v.Uint64
		case "limit":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 >= 1 && v.Uint64 <= 128
		case "configuration", "provider":
			valid = v.Kind == identity.FeatureText && queryScopeText(v.Text)
		case "effective-limits":
			valid = v.Kind == identity.FeatureBytes && len(v.Bytes) == 32 && [32]byte(v.Bytes) != ([32]byte{})
		}
		if !valid {
			return false
		}
	}
	return cursor != ([32]byte{}) && (cursorBytes == 0) == (cursor == sha256.Sum256(nil))
}

// StageSCIMManagedReconcileDryRunResult binds the encoded native result to
// this exact dry-run invocation after the selected participant has written it
// using the borrowed transaction. It retains only a digest, not result bytes.
func (w Work) StageSCIMManagedReconcileDryRunResult(owner FeatureExecutionContributor, wire []byte) error {
	if !w.scimManagedReconcileDryRunResultWork(owner) {
		return invalidWork()
	}
	if !w.state.sqlStarted || w.state.rows != nil || !w.state.featureApplying || w.state.featureCommitting ||
		w.state.featureApplyCommand == nil || w.state.scimReconcileDryRunResultDigest != ([32]byte{}) || !validSCIMManagedReconcileDryRunResultWire(wire) {
		return w.fail(w.state.ctx, invalidWork())
	}
	w.state.scimReconcileDryRunResultDigest = sha256.Sum256(wire)
	return nil
}

// ConfirmSCIMManagedReconcileDryRunResult verifies the selected participant's
// final read of its persisted result in the same transaction. The coordinator
// will not commit this profile without confirmation of the original bytes.
func (w Work) ConfirmSCIMManagedReconcileDryRunResult(owner FeatureExecutionContributor, wire []byte) error {
	if !w.scimManagedReconcileDryRunResultWork(owner) {
		return invalidWork()
	}
	if !w.state.sqlStarted || w.state.rows != nil || w.state.featureApplying || !w.state.featureCommitting ||
		w.state.featureCommitCommand == nil || w.state.scimReconcileDryRunResultConfirmed || !validSCIMManagedReconcileDryRunResultWire(wire) ||
		w.state.scimReconcileDryRunResultDigest != sha256.Sum256(wire) {
		return w.fail(w.state.ctx, invalidWork())
	}
	w.state.scimReconcileDryRunResultConfirmed = true
	return nil
}

func (w Work) scimManagedReconcileDryRunResultWork(owner FeatureExecutionContributor) bool {
	_, f, _, err := w.FeatureScope(owner)
	return err == nil && scimManagedReconcileDryRunSelected(&f)
}

func validSCIMManagedReconcileDryRunResultWire(wire []byte) bool {
	return len(wire) > 0 && len(wire) <= 4096
}

// SCIMManagedReconcileDryRunCommandIdentity returns the original authenticated
// command binding and fingerprint to the exact selected recovery participant.
// It does not disclose a historical result or authorize reading current data.
func (w RecoveryWork) SCIMManagedReconcileDryRunCommandIdentity(owner FeatureExecutionContributor) (identity.CommandBinding, [32]byte, error) {
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || !scimManagedReconcileDryRunSelected(&f) || w.state.plan.fingerprint == ([32]byte{}) {
		return identity.CommandBinding{}, [32]byte{}, invalidWork()
	}
	return b, w.state.plan.fingerprint, nil
}

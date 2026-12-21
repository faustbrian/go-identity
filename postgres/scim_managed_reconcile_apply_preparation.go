package postgres

import (
	"crypto/sha256"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	scimManagedReconcileApplyID            = "identity.scim.connection-reconcile-apply"
	scimManagedReconcileApplyPreparedEvent = scimManagedReconcileApplyID + ".prepared"
	scimManagedReconcileApplyProfile       = "identity-scim-managed-reconcile-apply-preparation-v1"
	// The native SCIM sealed original admits a bounded 16 KiB attachment plus
	// 4 KiB input; 32 KiB accommodates its canonical selected-child encoding.
	scimManagedReconcileApplyPreparationMaxBytes = 32768
)

// SCIMManagedReconcileApplyPlan freezes one selected child's original
// identities and canonical candidate commitment. It grants no membership effect
// and is not an Apply result. The authenticated initiating user remains in the
// parent binding, independently of ChildUserID. CandidateDigest excludes the
// parent fingerprint, which is not available until the command is constructed.
type SCIMManagedReconcileApplyPlan struct {
	ConnectionVersion uint64
	OrganizationID    string
	ChildCommandID    identity.CommandID
	ChildUserID       identity.UserID
	ChildResourceID   string
	CandidateDigest   [32]byte
}

func cloneSCIMManagedReconcileApply(p *SCIMManagedReconcileApplyPlan) *SCIMManagedReconcileApplyPlan {
	if p == nil {
		return nil
	}
	cloned := *p
	return &cloned
}

// SCIMManagedReconcileApplyRegistration identifies only protected preparation
// of one selected original child. Its unchanged connection receipt establishes
// neither child dispatch nor membership application. Composition must opt in.
func SCIMManagedReconcileApplyRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-reconcile-apply", Version: 1},
		Operation: identity.FeatureOperation{Owner: "scim", OperationID: scimManagedReconcileApplyID,
			SchemaID: scimManagedReconcileApplyID + ".one-withdrawal-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}
}

func scimManagedReconcileApplyClaimed(operation, schema string) bool {
	return operation == scimManagedReconcileApplyID || schema == SCIMManagedReconcileApplyRegistration().Operation.SchemaID || schema == SCIMManagedReconcileGroupAddRegistration().Operation.SchemaID
}

func scimManagedReconcileApplySelected(f *FeatureRegistration) bool {
	return f != nil && scimManagedReconcileApplyOperationSelected(f.Operation) && f.Contributor == SCIMManagedReconcileApplyRegistration().Contributor
}

func validSCIMManagedReconcileApplyBinding(b identity.CommandBinding) bool {
	if (b.ValidateFor(SCIMManagedReconcileApplyRegistration().Operation) != nil && b.ValidateFor(SCIMManagedReconcileGroupAddRegistration().Operation) != nil) ||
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

func validSCIMManagedReconcileApplyPlan(b identity.CommandBinding, p CommandPlan) bool {
	selected := p.SCIMReconcileApply
	if !validSCIMManagedReconcileApplyBinding(b) || !scimManagedReconcileApplySelected(p.Feature) || b.ValidateFor(p.Feature.Operation) != nil ||
		selected == nil || selected.ConnectionVersion == 0 || selected.CandidateDigest == ([32]byte{}) ||
		selected.ChildCommandID == b.CommandID || p.SubjectType != scimManagedReconcileSubject || len(p.Audits) != 1 ||
		p.SessionBearerSourceVersion != 0 || p.OAuthAccountAccessTokenGeneration != 0 || p.SCIMReconcileDryRunVersion != 0 ||
		p.SCIMManagedReconcileWithdrawal != nil ||
		p.Lifecycle != nil || p.Delivery != nil || p.Capability != nil || p.CapabilityIssuance != nil || p.AccountLinkState != nil ||
		p.SSOBreakGlassPolicyVersion != 0 || p.SSOBreakGlassConsumption != nil || p.PrivacyExportDownloadGeneration != 0 ||
		p.PrivacyExportCancellationVersion != 0 || p.SCIMBulkDenial != 0 || p.SCIMUserUpdate != nil || p.APIKeyVerification != nil ||
		p.OrganizationInvitationOrigin != nil || p.MFACompletion != nil || p.MFAContinuation != nil ||
		p.MagicLinkRegistration != nil || p.PasskeyRegistration != nil || p.IdentifierAdmission != nil || p.OTP != nil ||
		p.RiskEvidence != nil || p.CaptchaEvidence != nil || p.CommandCounters != nil || p.CaptchaReplayReservation ||
		p.SignupAcceptance || p.SignupCaptchaRequired || p.MagicLinkRequestAcceptance || p.PhoneSignupRequestAcceptance {
		return false
	}
	if _, err := identity.ParseCommandID(string(selected.ChildCommandID)); err != nil {
		return false
	}
	for _, value := range [...]string{selected.OrganizationID, string(selected.ChildUserID), selected.ChildResourceID} {
		if _, err := identity.ParseSubjectID(value); err != nil {
			return false
		}
	}
	a := p.Audits[0]
	digest := securityAuditScopeDigest(b, &p.Feature.Operation, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	if a.EventType != scimManagedReconcileApplyPreparedEvent || a.EventIndex != 0 || !a.Required || a.RetentionClass != "protected" || a.BindingDigest != digest {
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

func validSCIMManagedReconcileApplyCommand(command identity.Command, p CommandPlan) bool {
	f, ok := command.Feature()
	if !ok || !scimManagedReconcileApplySelected(p.Feature) || f.Operation != p.Feature.Operation ||
		!validSCIMManagedReconcileApplyPlan(f.Binding, p) || len(f.Fields) != 9 {
		return false
	}
	selected := p.SCIMReconcileApply
	for _, field := range f.Fields {
		v := field.Value
		var valid bool
		switch field.Name {
		case "organization":
			valid = v.Kind == identity.FeatureText && v.Text == selected.OrganizationID
		case "connection":
			valid = v.Kind == identity.FeatureText && v.Text == f.Binding.RecordID
		case "expected-version":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 == selected.ConnectionVersion
		case "mode":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 == 2
		case "provider":
			valid = v.Kind == identity.FeatureText && queryScopeText(v.Text)
		case "child-command":
			valid = v.Kind == identity.FeatureText && v.Text == string(selected.ChildCommandID)
		case "child-user":
			valid = v.Kind == identity.FeatureText && v.Text == string(selected.ChildUserID)
		case "child-resource":
			valid = v.Kind == identity.FeatureText && v.Text == selected.ChildResourceID
		case "candidate":
			valid = v.Kind == identity.FeatureBytes && len(v.Bytes) == 32 && [32]byte(v.Bytes) == selected.CandidateDigest
		}
		if !valid {
			return false
		}
	}
	return true
}

type scimManagedReconcileApplyPreparation struct {
	digest    [32]byte
	confirmed bool
}

// StageSCIMManagedReconcileApplyPreparation witnesses the exact canonical
// selected-child attachment during its original native invocation. It retains
// no bytes, authenticates no caller and reports no child or Apply outcome.
// Native persistence and the protected preparation audit share this Work.
func (w Work) StageSCIMManagedReconcileApplyPreparation(owner FeatureExecutionContributor, wire []byte) error {
	if err := w.usable(); err != nil {
		return err
	}
	if !w.scimManagedReconcileApplyPreparationWork(owner) || !w.state.sqlStarted || w.state.rows != nil ||
		!w.state.featureApplying || w.state.featureCommitting || w.state.featureApplyCommand == nil ||
		w.state.scimReconcileApplyPreparation != nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := w.RequireFeatureCommand(w.state.ctx, owner, *w.state.featureApplyCommand); err != nil {
		return err
	}
	if !w.scimManagedReconcileApplyPreparationWire(wire) {
		return w.fail(w.state.ctx, invalidWork())
	}
	w.state.scimReconcileApplyPreparation = &scimManagedReconcileApplyPreparation{digest: sha256.Sum256(wire)}
	return nil
}

// ConfirmSCIMManagedReconcileApplyPreparation checks the final exact original
// attachment in the same Work. A missing, changed or repeated confirmation
// prevents preparation commit, even if a callback ignores the rejection.
func (w Work) ConfirmSCIMManagedReconcileApplyPreparation(owner FeatureExecutionContributor, wire []byte) error {
	if err := w.usable(); err != nil {
		return err
	}
	if !w.scimManagedReconcileApplyPreparationWork(owner) || !w.state.sqlStarted || w.state.rows != nil ||
		w.state.featureApplying || !w.state.featureCommitting || w.state.featureCommitCommand == nil ||
		w.state.scimReconcileApplyPreparation == nil || w.state.scimReconcileApplyPreparation.confirmed {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := w.RequireFeatureExecutionCommand(w.state.ctx, owner, *w.state.featureCommitCommand); err != nil {
		return err
	}
	if !w.scimManagedReconcileApplyPreparationWire(wire) || w.state.scimReconcileApplyPreparation.digest != sha256.Sum256(wire) {
		return w.fail(w.state.ctx, invalidWork())
	}
	w.state.scimReconcileApplyPreparation.confirmed = true
	return nil
}

func (w Work) scimManagedReconcileApplyPreparationWork(owner FeatureExecutionContributor) bool {
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || !scimManagedReconcileApplySelected(&f) || w.state.execution == nil || w.state.execution.reservation == nil {
		return false
	}
	p := w.state.execution.reservation.plan
	return p != nil && p.binding == b && p.feature != nil && *p.feature == f && p.fingerprint != ([32]byte{}) && p.scimReconcileApply != nil
}

func (w Work) scimManagedReconcileApplyPreparationWire(wire []byte) bool {
	if len(wire) == 0 || len(wire) > scimManagedReconcileApplyPreparationMaxBytes {
		return false
	}
	return sha256.Sum256(wire) == w.state.execution.reservation.plan.scimReconcileApply.CandidateDigest
}

// SCIMManagedReconcileApplyCommandIdentity returns only original authenticated
// correlation to the exact selected recovery participant. It is not a committed
// preparation witness: a sealed original or matching fingerprint alone cannot
// resolve an unknown outcome or authorize child execution.
func (w RecoveryWork) SCIMManagedReconcileApplyCommandIdentity(owner FeatureExecutionContributor) (identity.CommandBinding, [32]byte, error) {
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || !scimManagedReconcileApplySelected(&f) || w.state.plan.scimReconcileApply == nil || w.state.plan.fingerprint == ([32]byte{}) {
		return identity.CommandBinding{}, [32]byte{}, invalidWork()
	}
	return b, w.state.plan.fingerprint, nil
}

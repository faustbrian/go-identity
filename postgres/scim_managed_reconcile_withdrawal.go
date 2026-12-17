package postgres

import (
	"fmt"
	"math"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const scimManagedReconcileWithdrawalID = "identity.scim.connection-reconcile.withdraw-membership"

const scimManagedReconcileWithdrawalProfile = "identity-scim-managed-reconcile-withdrawal-v1"

// SCIMManagedReconcileWithdrawalPlan freezes the original parent's exact child
// commitment and managed contribution version in the existing command journal.
// The commitment is produced and semantically validated by the native SCIM and
// Organization owners. It binds their full original parent authority, selected
// tenant/organization/provider/connection, resource incarnation, target, mapping
// and contribution versions. These scalars confer no authority on their own.
// This profile never updates a SCIM resource projection or its lifecycle.
type SCIMManagedReconcileWithdrawalPlan struct {
	ParentCommandID     identity.CommandID
	Commitment          [32]byte
	ContributionVersion uint64
}

func (SCIMManagedReconcileWithdrawalPlan) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SCIMManagedReconcileWithdrawalPlan(redacted)"))
}

func (SCIMManagedReconcileWithdrawalPlan) MarshalJSON() ([]byte, error) {
	return nil, invalidPlan()
}

func cloneSCIMManagedReconcileWithdrawal(p *SCIMManagedReconcileWithdrawalPlan) *SCIMManagedReconcileWithdrawalPlan {
	if p == nil {
		return nil
	}
	cloned := *p
	return &cloned
}

// SCIMManagedReconcileWithdrawalRegistration identifies only the native
// membership-only Apply child. It is separate from the connection dry-run and
// Bulk profiles and cannot select resource writes or lifecycle publication.
func SCIMManagedReconcileWithdrawalRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-reconcile-withdrawal", Version: 1},
		Operation: identity.FeatureOperation{Owner: "scim", OperationID: scimManagedReconcileWithdrawalID,
			SchemaID: scimManagedReconcileWithdrawalID + "-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired},
	}
}

func scimManagedReconcileWithdrawalClaimed(operation, schema string) bool {
	return operation == scimManagedReconcileWithdrawalID || schema == SCIMManagedReconcileWithdrawalRegistration().Operation.SchemaID
}

func scimManagedReconcileWithdrawalSelected(f *FeatureRegistration) bool {
	return f != nil && *f == SCIMManagedReconcileWithdrawalRegistration()
}

func validSCIMManagedReconcileWithdrawalBinding(b identity.CommandBinding) bool {
	if b.ValidateFor(SCIMManagedReconcileWithdrawalRegistration().Operation) != nil || b.ActorKind != authorization.SubjectUser {
		return false
	}
	// The actor is the original administrator, not necessarily the target user.
	for _, value := range [...]string{string(b.TenantID), string(b.UserID), string(b.ActorID), b.RecordID} {
		if _, err := identity.ParseSubjectID(value); err != nil {
			return false
		}
	}
	parent, err := identity.ParseCommandID(b.CorrelationID)
	return err == nil && parent != b.CommandID
}

func validSCIMManagedReconcileWithdrawalPlan(b identity.CommandBinding, p CommandPlan) bool {
	w := p.SCIMManagedReconcileWithdrawal
	if !validSCIMManagedReconcileWithdrawalBinding(b) || !scimManagedReconcileWithdrawalSelected(p.Feature) ||
		w == nil || string(w.ParentCommandID) != b.CorrelationID || w.Commitment == ([32]byte{}) ||
		w.ContributionVersion == 0 || w.ContributionVersion == math.MaxUint64 ||
		p.SubjectType != "scim_user" || len(p.Contributors) != 3 || len(p.Audits) != 1 ||
		p.SessionBearerSourceVersion != 0 || p.OAuthAccountAccessTokenGeneration != 0 ||
		p.SCIMReconcileApply != nil ||
		p.SCIMReconcileDryRunVersion != 0 || p.SCIMUserUpdate != nil || p.SCIMBulkDenial != 0 ||
		p.Lifecycle != nil || p.Delivery != nil || p.Capability != nil || p.CapabilityIssuance != nil || p.AccountLinkState != nil ||
		p.SSOBreakGlassPolicyVersion != 0 || p.SSOBreakGlassConsumption != nil || p.PrivacyExportDownloadGeneration != 0 ||
		p.PrivacyExportCancellationVersion != 0 || p.APIKeyVerification != nil || p.OrganizationInvitationOrigin != nil ||
		p.MFACompletion != nil || p.MFAContinuation != nil || p.MagicLinkRegistration != nil || p.PasskeyRegistration != nil ||
		p.IdentifierAdmission != nil || p.OTP != nil || p.RiskEvidence != nil || p.CaptchaEvidence != nil || p.CommandCounters != nil ||
		p.CaptchaReplayReservation || p.SignupAcceptance || p.SignupCaptchaRequired || p.MagicLinkRequestAcceptance || p.PhoneSignupRequestAcceptance {
		return false
	}
	a := p.Audits[0]
	digest := securityAuditScopeDigest(b, &p.Feature.Operation, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	if a.EventType != scimManagedReconcileWithdrawalID || a.EventIndex != 0 || !a.Required || a.RetentionClass != "protected" || a.BindingDigest != digest {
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
		default:
			return false
		}
	}
	return domain && owner && auditor
}

func validSCIMManagedReconcileWithdrawalCommand(command identity.Command, p CommandPlan) bool {
	f, ok := command.Feature()
	if !ok || f.Operation != SCIMManagedReconcileWithdrawalRegistration().Operation ||
		!validSCIMManagedReconcileWithdrawalPlan(f.Binding, p) || len(f.Fields) != 1 {
		return false
	}
	field := f.Fields[0]
	return field.Name == "organization.directory-membership" && field.Value.Kind == identity.FeatureBytes &&
		len(field.Value.Bytes) == 32 && [32]byte(field.Value.Bytes) == p.SCIMManagedReconcileWithdrawal.Commitment
}

// SCIMManagedReconcileWithdrawalCommandIdentity returns only original child
// identity to its exact selected recovery participant. The native owners must
// establish original parent custody and unchanged source facts independently;
// this method cannot authorize a child, disclose a result or reconstruct success.
func (w RecoveryWork) SCIMManagedReconcileWithdrawalCommandIdentity(owner FeatureExecutionContributor) (identity.CommandBinding, [32]byte, error) {
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || !scimManagedReconcileWithdrawalSelected(&f) || w.state.plan.fingerprint == ([32]byte{}) ||
		!validSCIMManagedReconcileWithdrawalPlan(b, w.state.plan.snapshot()) {
		return identity.CommandBinding{}, [32]byte{}, invalidWork()
	}
	return b, w.state.plan.fingerprint, nil
}

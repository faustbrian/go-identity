package postgres

import (
	"reflect"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const adminMFARecoveryIssueFactorGenerationField = "admin.mfa.recovery.issue.factor-generation"
const adminMFARecoveryIssuePurpose = "identity.mfa.admin-account-recovery"

func adminMFARecoveryIssueClaimed(b identity.CommandBinding) bool {
	op := adminMFARecoveryIssueOperation()
	return b.OperationID == op.OperationID || b.SchemaID == op.SchemaID
}

func adminMFARecoveryIssueSelected(f *FeatureRegistration) bool {
	return f != nil && f.Operation == adminMFARecoveryIssueOperation()
}

// The declaration fixes a positive current factor generation without changing
// it. Issuance is neither another reset nor a session-producing operation.
// CommandCounters is mandatory: the Product Reference risk matrix assigns this
// exact operation to CredentialMutation/ReserveWithCommand, not phone evidence.
func validAdminMFARecoveryIssueBase(b identity.CommandBinding, p CommandPlan) bool {
	op := adminMFARecoveryIssueOperation()
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser || b.RecordID != string(b.UserID) ||
		!adminMFARecoveryIssueSelected(p.Feature) || p.Feature.Contributor != native || p.SubjectType != "factor" ||
		p.Lifecycle == nil || p.Lifecycle.EventType != "factor.recovery_capability_issued.v1" || p.Lifecycle.EventIndex != 0 ||
		p.Lifecycle.BeforeVersion == 0 || p.Lifecycle.BeforeVersion != p.Lifecycle.AfterVersion ||
		p.CommandCounters == nil || p.CommandCounters.PolicyVersion == 0 || p.CommandCounters.Fingerprint == ([32]byte{}) || len(p.Audits) != 1 {
		return false
	}
	a := p.Audits[0]
	if a.EventType != op.OperationID || a.EventIndex != 0 || a.SchemaVersion != 1 || a.BindingDigest == ([32]byte{}) ||
		a.RetentionClass != "protected" || a.RetentionPolicyVersion == 0 || !a.Required || a.RequiredRecordCount != 1 ||
		a.MaxRecordBytes == 0 || a.MaxRecordBytes > 16384 || a.MaxAggregateBytes < a.MaxRecordBytes || a.MaxAggregateBytes > 16384 {
		return false
	}
	want := CommandPlan{Contributors: []ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, native,
		{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1},
	}, Feature: p.Feature, SubjectType: "factor", Lifecycle: p.Lifecycle, Audits: p.Audits, CommandCounters: p.CommandCounters, Digest: p.Digest}
	return reflect.DeepEqual(p, want)
}

func validAdminMFARecoveryIssueIssuance(p *CapabilityIssuancePlan) bool {
	return validCapabilityIssuancePlan(p) && len(p.Grants) == 1 && string(p.Grants[0].Purpose) == adminMFARecoveryIssuePurpose &&
		p.RegistrationUserID == "" && p.ResetRecipientUserID == "" && p.MagicLinkRecipientUserID == "" &&
		p.MagicLinkRecipientClass == MagicLinkRecipientClassUnspecified && p.MFAContinuationUserID == ""
}

// The generic wrappers recursively remove delivery, then issuance. Admit those
// exact intermediate structural forms without admitting them for execution.
func validAdminMFARecoveryIssueDeclaration(b identity.CommandBinding, p CommandPlan) bool {
	base := p
	if p.Delivery != nil {
		if !validAdminMFARecoveryIssueIssuance(p.CapabilityIssuance) || !validDeliveryPlan(p.Delivery) || len(p.Delivery.Intents) != 1 || len(base.Contributors) == 0 {
			return false
		}
		i := p.Delivery.Intents[0]
		if i.EffectIndex != 0 || i.SubjectID != string(b.UserID) || i.Purpose != b.OperationID ||
			!i.ExpiresAt.Equal(p.CapabilityIssuance.Grants[0].ExpiresAt) || base.Contributors[len(base.Contributors)-1] != p.Delivery.Contributor {
			return false
		}
		base.Contributors = base.Contributors[:len(base.Contributors)-1]
		base.Delivery = nil
	}
	if p.CapabilityIssuance != nil {
		if !validAdminMFARecoveryIssueIssuance(p.CapabilityIssuance) || len(base.Contributors) == 0 || base.Contributors[len(base.Contributors)-1] != p.CapabilityIssuance.Contributor {
			return false
		}
		base.Contributors = base.Contributors[:len(base.Contributors)-1]
		base.CapabilityIssuance = nil
	}
	return validAdminMFARecoveryIssueBase(b, base)
}

func validAdminMFARecoveryIssuePlan(b identity.CommandBinding, p CommandPlan) bool {
	return p.CapabilityIssuance != nil && p.Delivery != nil && validAdminMFARecoveryIssueDeclaration(b, p)
}

func adminMFARecoveryIssuePreparationFinal(b identity.CommandBinding, original, final CommandPlan) bool {
	if !validAdminMFARecoveryIssueBase(b, original) || !validAdminMFARecoveryIssuePlan(b, final) ||
		len(final.Contributors) != len(original.Contributors)+2 || !slices.Equal(original.Contributors, final.Contributors[:len(original.Contributors)]) {
		return false
	}
	base := final
	base.Contributors = base.Contributors[:len(original.Contributors)]
	base.CapabilityIssuance, base.Delivery = nil, nil
	base.Digest = original.Digest
	return reflect.DeepEqual(original, base)
}

// Every phase uses the registered native admission and final-check owners.
// Their original session, approval, factor and channel checks remain mandatory;
// these structural checks cannot manufacture those authorities.
func validAdminMFARecoveryIssueOwner(owner any) bool {
	_, admitted := owner.(FeatureAdmissionPreparationContributor)
	_, final := owner.(FeatureCommitContributor)
	return admitted && final
}

func validAdminMFARecoveryIssueCommand(command identity.Command, p CommandPlan) bool {
	spec, ok := adminMFARecoveryIssueOriginalIssueCommand(command)
	if !ok || !validAdminMFARecoveryIssueDeclaration(spec.Binding, p) {
		return false
	}
	seen := false
	for _, f := range spec.Fields {
		if f.Name != adminMFARecoveryIssueFactorGenerationField {
			continue
		}
		v := f.Value
		if seen || v.Kind != identity.FeatureUint64 || v.Uint64 != p.Lifecycle.BeforeVersion ||
			v.Text != "" || len(v.Bytes) != 0 || v.Int64 != 0 || v.Bool || v.Time != (time.Time{}) {
			return false
		}
		seen = true
	}
	return seen
}

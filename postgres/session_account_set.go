package postgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	accountSetEnroll       = "identity.session.container-enroll"
	accountSetSelect       = "identity.session.select-active"
	accountSetSelfSelected = "session.account-set.self-selected.v1"
)

func sessionAccountSetDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.account-set", Version: 1}
}

// SessionAccountSetEnrollRegistration registers only the native browser
// account-set owner. A registration does not authenticate either session.
func SessionAccountSetEnrollRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: sessionAccountSetDescriptor(),
		Operation: identity.FeatureOperation{Owner: "identity/session", OperationID: accountSetEnroll, SchemaID: "session-container-enroll", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired},
	}
}

// SessionAccountSetSelectRegistration registers native active selection. Its
// unchanged-version transition is only for selecting the current member.
func SessionAccountSetSelectRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: sessionAccountSetDescriptor(),
		Operation: identity.FeatureOperation{Owner: "identity/session", OperationID: accountSetSelect, SchemaID: "session-select-active", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}
}

func sessionAccountSetRegistration(op identity.FeatureOperation) FeatureRegistration {
	for _, r := range [...]FeatureRegistration{SessionAccountSetEnrollRegistration(), SessionAccountSetSelectRegistration()} {
		if op.OperationID == r.Operation.OperationID || op.SchemaID == r.Operation.SchemaID {
			return r
		}
	}
	return FeatureRegistration{}
}

func validSessionAccountSetPlan(b identity.CommandBinding, p CommandPlan) bool {
	if p.Feature == nil || *p.Feature != sessionAccountSetRegistration(p.Feature.Operation) || b.ValidateFor(p.Feature.Operation) != nil ||
		b.ActorKind != authorization.SubjectUser || len(b.RecordID) < 16 || p.SubjectType != "session_set" ||
		p.CommandCounters == nil || p.Lifecycle == nil || len(p.Audits) != 1 ||
		p.Audits[0].EventType != b.OperationID || p.Audits[0].RetentionClass != "protected" {
		return false
	}
	// These are local locator mutations, not authority-producing phases.
	if p.Capability != nil || p.CapabilityIssuance != nil || p.Delivery != nil || p.OTP != nil || p.RiskEvidence != nil ||
		p.CaptchaEvidence != nil || p.CaptchaReplayReservation || p.IdentifierAdmission != nil {
		return false
	}
	l := p.Lifecycle
	if p.Feature.Operation.ValidateRecordVersions(l.BeforeVersion, l.AfterVersion) != nil {
		return false
	}
	self := string(b.ActorID) == string(b.UserID)
	switch b.OperationID {
	case accountSetEnroll:
		return l.EventType == "session.account-set.enrolled.v1" && (l.BeforeVersion == 0) == self
	case accountSetSelect:
		if l.BeforeVersion == 0 {
			return false
		}
		if l.EventType == accountSetSelfSelected {
			return self && l.BeforeVersion != l.AfterVersion
		}
		return l.EventType == "session.account-set.selected.v1" && (l.BeforeVersion == l.AfterVersion) == self
	default:
		return false
	}
}

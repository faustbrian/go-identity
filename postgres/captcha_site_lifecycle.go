package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// CaptchaSiteResource is the exact current-authorization resource for the
// provisioned site. A user or anonymous-flow resource cannot substitute for it.
const CaptchaSiteResource = "identity.captcha-site"

// CaptchaSiteDisableRegistration identifies only the selected native site owner.
// Registration is not provisioning, current authority or permission to mutate.
func CaptchaSiteDisableRegistration() FeatureRegistration {
	return FeatureRegistration{Operation: identity.CaptchaSiteDisableOperation(), Contributor: ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.captcha-site", Version: 1}}
}

// CanonicalCaptchaSiteLifecycleContributor selects canonical site-disabled
// publication through the existing outbox phase. Legacy-only adapters cannot
// satisfy this capability and must reject before any admission or mutation.
type CanonicalCaptchaSiteLifecycleContributor interface {
	LifecycleContributor
	CanonicalCaptchaSiteLifecycleSchema() identity.LifecycleEventSchemaV1
}

func recordFeatureEvent(reg FeatureRegistration) string {
	for _, r := range recordFeatureTable {
		if r.registration == reg {
			return r.event
		}
	}
	return ""
}

// recordFeature is one record-subject feature registration with its
// lifecycle event and audit subject type.
type recordFeature struct {
	registration   FeatureRegistration
	event, subject string
}

// recordFeatureTable is every record-subject feature. recordFeatureEvent,
// recordFeatureSubject and the registry's reservation of record-feature IDs
// and schemas all read it, so a record feature added here is reserved with
// it. It is built once, since it is read for every command.
var recordFeatureTable = append([]recordFeature{
	{RiskPolicyChangeRegistration(), string(identity.LifecycleRiskPolicyChangedV1), "risk_policy"},
	{HIBPConfigurationChangeRegistration(), string(identity.LifecycleHIBPConfigurationChangedV1), "hibp_configuration"},
	{HIBPCacheResetRegistration(), string(identity.LifecycleHIBPCacheResetV1), "hibp_configuration"},
	{CaptchaSiteSecretRotateRegistration(), string(identity.LifecycleCaptchaSecretRotatedV1), "captcha_site"},
	{CaptchaSiteConfigurationChangeRegistration(), string(identity.LifecycleCaptchaConfigurationChangedV1), "captcha_site"},
	{CaptchaSiteDisableRegistration(), string(identity.LifecycleCaptchaSiteDisabledV1), "captcha_site"},
	{TenantDisableRegistration(), tenantLifecycleRecordEvent(TenantDisableRegistration()), tenantLifecycleSubject},
	{TenantRestoreRegistration(), tenantLifecycleRecordEvent(TenantRestoreRegistration()), tenantLifecycleSubject},
	{OrganizationDeletionCloseRegistration(), organizationDeletionCloseRecordEvent(OrganizationDeletionCloseRegistration()), organizationDeletionCloseSubject},
	{UserAnonymizeSettleRegistration(), identity.UserAnonymizedEvent, userAnonymizeSettleSubject},
	{SSODirectorySyncSourcePassFinishRegistration(), ssoDirectorySyncRecordEvent(SSODirectorySyncSourcePassFinishRegistration()), ssoDirectorySyncGenerationSubject},
	{SSODirectorySyncSourcePassAdvanceRegistration(), ssoDirectorySyncRecordEvent(SSODirectorySyncSourcePassAdvanceRegistration()), ssoDirectorySyncGenerationSubject},
	{SSOSCIMDeletionOrganizationDeletionRegistration(), ssoSCIMDeletionAcknowledgedEvent, ssoSCIMDeletionSubject},
	{SSODirectoryGenerationCloseOrganizationDeletionRegistration(), ssoDirectoryGenerationClosedEvent, ssoDirectorySyncGenerationSubject},
}, scimOrganizationDeletionRecordFeatures()...)

func recordFeatureSubject(reg FeatureRegistration) string {
	for _, r := range recordFeatureTable {
		if r.registration == reg {
			return r.subject
		}
	}
	return ""
}

func canonicalSiteEventID(command identity.Command) identity.LifecycleEventID {
	s, ok := command.Feature()
	if !ok || s.Operation != identity.CaptchaSiteDisableOperation() && s.Operation != identity.CaptchaSiteConfigurationChangeOperation() && s.Operation != identity.CaptchaSiteSecretRotateOperation() {
		return ""
	}
	var id identity.LifecycleEventID
	for _, f := range s.Fields {
		if f.Name == "site.event-id" {
			if id != "" || f.Value.Kind != identity.FeatureText {
				return ""
			}
			id = identity.LifecycleEventID(f.Value.Text)
		}
	}
	if !validCanonicalLifecycleID(id, s.Binding.CommandID) {
		return ""
	}
	return id
}

func canonicalContributorSupports(c Contributor, p CommandPlan) bool {
	if p.Lifecycle == nil || p.Lifecycle.CanonicalEventID == "" {
		return true
	}
	if p.Feature != nil && *p.Feature == RiskPolicyChangeRegistration() {
		owner, ok := c.(CanonicalRiskPolicyLifecycleContributor)
		return ok && owner.CanonicalRiskPolicyLifecycleSchema() == identity.LifecycleRiskPolicyChangedV1
	}
	if p.Feature != nil && *p.Feature == CanonicalSessionRevokeOneRegistration() {
		owner, ok := c.(CanonicalSessionRevokedLifecycleContributor)
		return ok && owner.CanonicalSessionRevokedLifecycleSchema() == identity.LifecycleSessionRevokedV1
	}
	if p.Feature != nil && *p.Feature == CanonicalSessionRevokeFamilyRegistration() {
		owner, ok := c.(CanonicalSessionFamilyRevokedLifecycleContributor)
		return ok && owner.CanonicalSessionFamilyRevokedLifecycleSchema() == identity.LifecycleSessionFamilyRevokedV1
	}
	if p.Feature != nil && *p.Feature == HIBPConfigurationChangeRegistration() {
		owner, ok := c.(CanonicalHIBPConfigurationLifecycleContributor)
		return ok && owner.CanonicalHIBPConfigurationLifecycleSchema() == identity.LifecycleHIBPConfigurationChangedV1
	}
	if p.Feature != nil && *p.Feature == HIBPCacheResetRegistration() {
		owner, ok := c.(CanonicalHIBPCacheResetLifecycleContributor)
		return ok && owner.CanonicalHIBPCacheResetLifecycleSchema() == identity.LifecycleHIBPCacheResetV1
	}
	if p.Feature != nil && *p.Feature == CaptchaSiteSecretRotateRegistration() {
		owner, ok := c.(CanonicalCaptchaSecretLifecycleContributor)
		return ok && owner.CanonicalCaptchaSecretLifecycleSchema() == identity.LifecycleCaptchaSecretRotatedV1
	}
	if p.Feature != nil && *p.Feature == CaptchaSiteConfigurationChangeRegistration() {
		owner, ok := c.(CanonicalCaptchaConfigurationLifecycleContributor)
		return ok && owner.CanonicalCaptchaConfigurationLifecycleSchema() == identity.LifecycleCaptchaConfigurationChangedV1
	}
	if p.Feature != nil && *p.Feature == CaptchaSiteDisableRegistration() {
		owner, ok := c.(CanonicalCaptchaSiteLifecycleContributor)
		return ok && owner.CanonicalCaptchaSiteLifecycleSchema() == identity.LifecycleCaptchaSiteDisabledV1
	}
	owner, ok := c.(CanonicalCreationLifecycleContributor)
	return ok && owner.CanonicalLifecycleSchema() == identity.LifecycleIdentityCreatedV1
}

func validCanonicalSitePlan(b identity.CommandBinding, p CommandPlan) bool {
	if p.CaptchaConfigurationSuccessor {
		return validCaptchaConfigurationSuccessorPlan(b, p)
	}
	return p.Feature != nil && canonicalCaptchaSiteRegistration(*p.Feature) && p.SubjectType == "captcha_site" &&
		p.Lifecycle != nil && p.Lifecycle.EventType == recordFeatureEvent(*p.Feature) && p.Lifecycle.EventIndex == 0 &&
		p.Lifecycle.BeforeVersion == 1 && p.Lifecycle.AfterVersion == 2 && validCanonicalLifecycleID(p.Lifecycle.CanonicalEventID, b.CommandID)
}

func canonicalSiteLifecycle(w Work, p LifecyclePlan, at time.Time) (identity.LifecycleEnvelopeV1, error) {
	b := w.state.binding
	if w.state.feature == nil || *w.state.feature != CaptchaSiteDisableRegistration() || w.state.featureReceipt == nil ||
		w.state.featureReceipt.Operation != identity.CaptchaSiteDisableOperation() || w.state.featureReceipt.BeforeVersion != p.BeforeVersion ||
		w.state.featureReceipt.AfterVersion != p.AfterVersion || w.state.featureCommitCommand == nil || canonicalSiteEventID(*w.state.featureCommitCommand) != p.CanonicalEventID {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	return identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: p.CanonicalEventID, Schema: identity.LifecycleCaptchaSiteDisabledV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateCaptchaSiteV1, AggregateID: identity.SubjectID(b.RecordID), AggregateVersion: p.AfterVersion,
		TenantID: b.TenantID, CommandID: b.CommandID, OccurredAtMicroseconds: at.UnixMicro(), PolicyVersion: b.PolicyVersion,
		Actor: identity.LifecycleActorV1{Kind: b.ActorKind, ID: identity.SubjectID(b.ActorID)}, CorrelationID: identity.CommandID(b.CorrelationID),
		SiteDisabled: identity.LifecycleCaptchaSiteDisabledPayloadV1{BeforeVersion: p.BeforeVersion},
	})
}

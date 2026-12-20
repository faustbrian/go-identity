package postgres

import (
	identity "github.com/faustbrian/go-identity"
	"time"
)

// CaptchaSiteConfigurationChangeRegistration is the same native site owner,
// with a distinct closed command profile. It grants no provisioning authority.
func CaptchaSiteConfigurationChangeRegistration() FeatureRegistration {
	return FeatureRegistration{Operation: identity.CaptchaSiteConfigurationChangeOperation(), Contributor: CaptchaSiteDisableRegistration().Contributor}
}

// CanonicalCaptchaConfigurationLifecycleContributor is an opt-in capability of
// the same existing outbox phase. No legacy fallback is valid for this profile.
type CanonicalCaptchaConfigurationLifecycleContributor interface {
	LifecycleContributor
	CanonicalCaptchaConfigurationLifecycleSchema() identity.LifecycleEventSchemaV1
}

func canonicalCaptchaSiteRegistration(reg FeatureRegistration) bool {
	return reg == CaptchaSiteDisableRegistration() || reg == CaptchaSiteConfigurationChangeRegistration() || reg == CaptchaSiteSecretRotateRegistration()
}

func canonicalConfigurationLifecycle(w Work, p LifecyclePlan, at time.Time) (identity.LifecycleEnvelopeV1, error) {
	b := w.state.binding
	if w.state.feature == nil || *w.state.feature != CaptchaSiteConfigurationChangeRegistration() || w.state.featureReceipt == nil ||
		w.state.featureReceipt.Operation != identity.CaptchaSiteConfigurationChangeOperation() || w.state.featureReceipt.BeforeVersion != p.BeforeVersion ||
		w.state.featureReceipt.AfterVersion != p.AfterVersion || w.state.featureCommitCommand == nil || canonicalSiteEventID(*w.state.featureCommitCommand) != p.CanonicalEventID {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	return identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: p.CanonicalEventID, Schema: identity.LifecycleCaptchaConfigurationChangedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateCaptchaSiteV1, AggregateID: identity.SubjectID(b.RecordID), AggregateVersion: p.AfterVersion,
		TenantID: b.TenantID, CommandID: b.CommandID, OccurredAtMicroseconds: at.UnixMicro(), PolicyVersion: b.PolicyVersion,
		Actor: identity.LifecycleActorV1{Kind: b.ActorKind, ID: identity.SubjectID(b.ActorID)}, CorrelationID: identity.CommandID(b.CorrelationID),
		ConfigurationChanged: identity.LifecycleCaptchaConfigurationChangedPayloadV1{BeforeVersion: p.BeforeVersion},
	})
}

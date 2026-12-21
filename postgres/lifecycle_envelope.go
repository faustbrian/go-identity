package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// CanonicalCreationLifecycleContributor is the opt-in capability of the same
// lifecycle phase, not another emitter. The selected owner rejects legacy-only
// adapters before admission; the default profile requires no new capability.
type CanonicalCreationLifecycleContributor interface {
	LifecycleContributor
	CanonicalLifecycleSchema() identity.LifecycleEventSchemaV1
}

func validCanonicalLifecycleID(event identity.LifecycleEventID, command identity.CommandID) bool {
	_, err := identity.ParseLifecycleEventID(string(event))
	return err == nil && string(event) != string(command)
}

func canonicalLifecycleCommandMatches(command identity.Command, plan CommandPlan) bool {
	if plan.CaptchaConfigurationSuccessor && !captchaConfigurationSuccessorCommand(command) {
		return false
	}
	var selected identity.LifecycleEventID
	if plan.Lifecycle != nil {
		selected = plan.Lifecycle.CanonicalEventID
	}
	spec, creation := command.CreateUser()
	if !creation {
		if spec, ok := command.Feature(); ok && spec.Operation == identity.RiskPolicyChangeOperation() {
			return selected != "" && selected == canonicalRiskPolicyEventID(command)
		}
		if spec, ok := command.Feature(); ok && spec.Operation == CanonicalSessionRevokeOneRegistration().Operation {
			return canonicalSessionRevokedCommandMatches(command, plan)
		}
		if spec, ok := command.Feature(); ok && spec.Operation == CanonicalSessionRevokeFamilyRegistration().Operation {
			return canonicalSessionFamilyRevokedCommandMatches(command, plan)
		}
		if spec, ok := command.Feature(); ok && spec.Operation == identity.HIBPConfigurationChangeOperation() {
			return selected != "" && selected == canonicalHIBPConfigurationEventID(command)
		}
		if spec, ok := command.Feature(); ok && spec.Operation == identity.HIBPCacheResetOperation() {
			return selected != "" && selected == canonicalHIBPCacheResetEventID(command)
		}
		if spec, ok := command.Feature(); ok && (spec.Operation == identity.CaptchaSiteDisableOperation() || spec.Operation == identity.CaptchaSiteConfigurationChangeOperation() || spec.Operation == identity.CaptchaSiteSecretRotateOperation()) {
			return selected != "" && selected == canonicalSiteEventID(command)
		}
		return selected == ""
	}
	return spec.LifecycleEventID == selected
}

// Reuse the already audited native creation and primary time. No caller clock,
// event emitter, transaction, ID allocation or mutation is introduced here.
func canonicalCreationLifecycle(w Work, plan LifecyclePlan, at time.Time) (identity.LifecycleEnvelopeV1, error) {
	b := w.state.binding
	created := w.state.creation
	if created == nil || created.ID != b.UserID || created.TenantID != b.TenantID || created.Version != 1 || created.Status != identity.StatusActive || b.OperationID != "identity.user.create" || plan.EventType != "identity.created.v1" || plan.EventIndex != 0 || plan.BeforeVersion != 0 || plan.AfterVersion != 1 {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	return identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: plan.CanonicalEventID, Schema: identity.LifecycleIdentityCreatedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateIdentityV1, AggregateID: identity.SubjectID(b.UserID), AggregateVersion: created.Version,
		TenantID: b.TenantID, CommandID: b.CommandID, OccurredAtMicroseconds: at.UnixMicro(), PolicyVersion: b.PolicyVersion,
		Actor: identity.LifecycleActorV1{Kind: b.ActorKind, ID: identity.SubjectID(b.ActorID)}, CorrelationID: identity.CommandID(b.CorrelationID),
		Payload: identity.LifecycleIdentityCreatedPayloadV1{Status: created.Status},
	})
}

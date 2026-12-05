package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestSSORecoveryPreAuthRecipientSelectsOnlyFrozenRecoveryProfile(t *testing.T) {
	op := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.preauth-issue", SchemaID: "session-preauth-issue-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{TenantID: "fixture-tenant", CommandID: id, AnonymousFlowID: string(flow), RecordID: string(flow), ActorID: "recovery-service", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "configured-recovery", PolicyVersion: 3, CorrelationID: "fixture"}
	if err := binding.ValidateFor(op); err != nil {
		t.Fatal("malformed recovery test fixture", err)
	}
	registration := FeatureRegistration{Operation: op, Contributor: (&scopeFeatureParticipant{}).Descriptor()}
	transition := LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}
	for _, kind := range []string{"recovery", "ordinary", "other-purpose", "absent-recipient", "malformed-recipient", "other-registration", "other-transition", "other-actor"} {
		t.Run(kind, func(t *testing.T) {
			b, r, p := binding, registration, transition
			action, recipient := "identity.sso.break-glass.consume", "fixture-recipient"
			purpose := uint64(2)
			switch kind {
			case "ordinary":
				action = "identity.otp.signin"
			case "other-purpose":
				purpose = 1
			case "malformed-recipient":
				recipient = "not a valid subject"
			case "other-registration":
				r.Contributor.Version++
			case "other-transition":
				p.AfterVersion++
			case "other-actor":
				b.ActorKind = authorization.SubjectUser
			}
			fields := []identity.FeatureField{
				{Name: "flow.action", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: action}},
				{Name: "flow.purpose", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: purpose}},
			}
			if kind != "absent-recipient" {
				fields = append(fields, identity.FeatureField{Name: "flow.sso-recovery.recipient", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: recipient}})
			}
			got := ssoRecoveryPreAuthRecipient(b, r, p, identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
			if kind == "recovery" && got != identity.UserID(recipient) || kind != "recovery" && got != "" {
				t.Fatal("recipient selection escaped the exact original native recovery profile")
			}
		})
	}
}

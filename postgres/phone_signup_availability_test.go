package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type phoneSignupAvailability interface {
	AdmitPhoneSignupNumber(context.Context, FeaturePreparationContributor, identity.Command, PhoneSignupNumberIntent, *PhoneEnrollmentDomain) (bool, error)
	SelectPhoneSignupNumber(context.Context, FeatureExecutionContributor, identity.Command, PhoneSignupNumberIntent, *PhoneEnrollmentDomain) (bool, error)
}

type phoneSignupAvailabilityOwner struct{ FeaturePreparationContributor }

func phoneSignupAvailabilityCommand(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	command, err := identity.NewFeaturePreAuthCommand(spec, auth.NewBearerCredential(strings.Repeat("A", 43)))
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func phoneSignupAvailabilityFixture(t *testing.T, phase string) (Work, *phoneSignupAvailabilityOwner, identity.Command, PhoneSignupNumberIntent, *PhoneEnrollmentDomain) {
	t.Helper()
	registration := PhoneSignupSendRegistration()
	binding := codecBinding()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = registration.Operation.OperationID, registration.Operation.SchemaID, registration.Operation.SchemaVersion
	binding.AnonymousFlowID, binding.UserID = "AQEBAQEBAQEBAQEBAQEBAQ", ""
	binding.ActorKind, binding.ActorID = authorization.SubjectServiceAccount, "public-phone-signup"
	binding.RecordID = string(binding.CommandID)
	command := phoneSignupAvailabilityCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: []identity.FeatureField{{Name: "request", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "synthetic-signup"}}}})
	intent := PhoneSignupNumberIntent{TenantID: binding.TenantID, AnonymousFlowID: identity.PreAuthTransactionID(binding.AnonymousFlowID), CanonicalNumber: "+12025550123", NormalizationProfile: phoneEnrollmentIntent().Change.NormalizationProfile, NormalizationVersion: 1, OriginalIdentifierBinding: [32]byte{7}, NumberIdentifierBinding: [32]byte{7}}
	domain := &PhoneEnrollmentDomain{repository: &Repository{}, profile: intent.NormalizationProfile, version: 1, reuse: identifierMutationPolicy{currentKeyVersion: 1, keys: map[uint32][32]byte{1: {1}}, reuseCooldown: time.Hour}}
	owner := &phoneSignupAvailabilityOwner{}
	plan := &admittedKernelPlan{binding: binding, fingerprint: [32]byte{1}, feature: &registration, contributors: []registeredContributor{{descriptor: domain.repository.Descriptor(), contributor: domain.repository}}}
	w := Work{state: &workState{ctx: t.Context(), binding: binding, generation: 1, feature: &registration, featureInvocation: owner, lifecycle: &workLifecycle{}, execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 1}}}}}
	switch phase {
	case "prepare":
		w.state.featurePreparationCommand, w.state.featurePreparationPlan = &command, plan
	case "apply":
		w.state.featureApplying, w.state.featureApplyCommand = true, &command
	case "commit":
		w.state.featureCommitting, w.state.featureCommitCommand = true, &command
	}
	return w, owner, command, intent, domain
}

func TestPhoneSignupAvailabilityDeniesMissingOriginalScope(t *testing.T) {
	gate, ok := any(Work{}).(phoneSignupAvailability)
	if !ok {
		t.Fatal("native phone signup has no preparation and final number-availability gate")
	}
	if available, err := gate.AdmitPhoneSignupNumber(t.Context(), nil, identity.Command{}, PhoneSignupNumberIntent{}, nil); available || err == nil {
		t.Fatal("zero Work admitted phone signup")
	}
	for _, phase := range []string{"prepare", "apply", "commit"} {
		for _, mode := range []string{"wrong-tenant", "wrong-original-flow", "missing-original-binding", "different-number-binding", "wrong-normalization", "invalid-number", "foreign-domain", "returned-invocation", "missing-original-command", "enrollment-schema", "missing-original-cookie"} {
			t.Run(phase+"/"+mode, func(t *testing.T) {
				w, owner, command, intent, domain := phoneSignupAvailabilityFixture(t, phase)
				switch mode {
				case "wrong-tenant":
					intent.TenantID = "other-tenant"
				case "wrong-original-flow":
					intent.AnonymousFlowID = "AgICAgICAgICAgICAgICAg"
				case "missing-original-binding":
					intent.OriginalIdentifierBinding = [32]byte{}
				case "different-number-binding":
					intent.NumberIdentifierBinding[0]++
				case "wrong-normalization":
					intent.NormalizationVersion++
				case "invalid-number":
					intent.CanonicalNumber = "2025550123"
				case "foreign-domain":
					copy := *domain
					copy.repository = &Repository{}
					domain = &copy
				case "returned-invocation":
					w.state.featureInvocation = nil
				case "missing-original-command":
					w.state.featurePreparationCommand, w.state.featureApplyCommand, w.state.featureCommitCommand = nil, nil, nil
				case "enrollment-schema":
					copy := *w.state.feature
					copy.Operation = phoneEnrollmentOperation()
					w.state.feature = &copy
				case "missing-original-cookie":
					spec, _ := command.Feature()
					command = featureCodecCommand(t, spec)
					if phase == "prepare" {
						w.state.featurePreparationCommand = &command
					} else if phase == "apply" {
						w.state.featureApplyCommand = &command
					} else {
						w.state.featureCommitCommand = &command
					}
				}
				gate := any(w).(phoneSignupAvailability)
				var available bool
				var err error
				if phase == "prepare" {
					available, err = gate.AdmitPhoneSignupNumber(t.Context(), owner, command, intent, domain)
				} else {
					available, err = gate.SelectPhoneSignupNumber(t.Context(), owner, command, intent, domain)
				}
				if available || err == nil || w.state.failed == nil || w.state.sqlStarted {
					t.Fatal("invalid original signup input reached SQL or did not poison live Work", err)
				}
			})
		}
	}
}

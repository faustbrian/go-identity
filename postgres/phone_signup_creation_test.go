package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type phoneSignupCreationOwner struct {
	FeatureCommitContributor
	intent PhoneSignupCreationIntent
	domain *PhoneEnrollmentDomain
}

func (*phoneSignupCreationOwner) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/phone/postgres", ContractID: "identity.phone", Version: 1}
}
func (*phoneSignupCreationOwner) AdmitFeaturePreparation(context.Context, Work, identity.Command) error {
	return nil
}
func (p *phoneSignupCreationOwner) PhoneSignupCreation(identity.Command) (PhoneSignupCreationIntent, *PhoneEnrollmentDomain, error) {
	return p.intent, p.domain, nil
}

func phoneSignupCreationFixture(t *testing.T) (*phoneSignupCreationOwner, identity.FeatureCommandSpec, CommandPlan) {
	t.Helper()
	registration := PhoneSignupVerifyRegistration()
	b := codecBinding()
	b.OperationID, b.SchemaID, b.SchemaVersion = registration.Operation.OperationID, registration.Operation.SchemaID, registration.Operation.SchemaVersion
	b.UserID, b.AnonymousFlowID = "", "AQEBAQEBAQEBAQEBAQEBAQ"
	b.ActorID, b.ActorKind, b.RecordID = "phone-signup", authorization.SubjectServiceAccount, string(b.CommandID)
	i := PhoneSignupCreationIntent{Creation: registrationIntentFixture().Creation,
		Identifier: identity.Identifier{ID: "signup-phone", UserID: "signup-user", Kind: identity.IdentifierPhone,
			CanonicalValue: "+358401234567", DisplayValue: "+358 40 1234567", NormalizationProfile: phoneEnrollmentIntent().Change.NormalizationProfile,
			NormalizationVersion: 1, Version: 1}, EnrollmentCommandID: "AgICAgICAgICAgICAgICAg"}
	i.Creation.Binding = b
	i.Creation.Binding.OperationID, i.Creation.Binding.SchemaID, i.Creation.Binding.SchemaVersion = "identity.user.create", "fields", 1
	i.Creation.Binding.AnonymousFlowID, i.Creation.Binding.UserID = "", i.Identifier.UserID
	i.Creation.Binding.RecordID = ""
	if _, err := identity.NewUserCreationCommand(i.Creation); err != nil {
		t.Fatal("prospective kernel creation binding", err)
	}
	if err := i.Identifier.Validate(i.Creation.Binding.UserID); err != nil {
		t.Fatal("initial canonical phone identifier", err)
	}
	fields, err := PhoneSignupCreationFields(i)
	if err != nil {
		t.Fatal("frozen signup creation fields", err)
	}
	owner := &phoneSignupCreationOwner{intent: i, domain: &PhoneEnrollmentDomain{repository: &Repository{},
		profile: i.Identifier.NormalizationProfile, version: 1,
		reuse: identifierMutationPolicy{currentKeyVersion: 1, keys: map[uint32][32]byte{1: {7}}, reuseCooldown: time.Hour}}}
	plan := CommandPlan{Feature: &registration, SubjectType: "authentication_attempt",
		OTP:       &OTPAttemptPlan{Mode: OTPConsume, ChallengeID: string(i.EnrollmentCommandID)},
		Lifecycle: &LifecyclePlan{EventType: "identifier.verified.v1", AfterVersion: 1},
		Audits:    []AuditPlan{{EventType: "identity.identifier.verify", Required: true, RetentionClass: "protected"}}}
	return owner, identity.FeatureCommandSpec{Binding: b, Operation: registration.Operation, Fields: fields}, plan
}

func phoneSignupCreationCommandFixture(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	code, err := authproof.NewOneTimeCode("123456")
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureOneTimeCodePreAuthCommand(spec, code, auth.NewBearerCredential(strings.Repeat("A", 43)))
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestPhoneSignupCreationBindsOriginalAnonymousPhoneAndCreation(t *testing.T) {
	owner, spec, plan := phoneSignupCreationFixture(t)
	command := phoneSignupCreationCommandFixture(t, spec)
	got, domain, err := phoneSignupCreationCommand(owner, command, plan)
	if err != nil || domain != owner.domain || got.Identifier != owner.intent.Identifier || got.Creation.Binding != owner.intent.Creation.Binding {
		t.Fatal("original anonymous phone creation rejected", err)
	}
	for index := range spec.Fields {
		t.Run(spec.Fields[index].Name, func(t *testing.T) {
			changed := spec
			changed.Fields = append([]identity.FeatureField(nil), spec.Fields...)
			value := &changed.Fields[index].Value
			switch value.Kind {
			case identity.FeatureText:
				value.Text += "other"
			case identity.FeatureUint64:
				value.Uint64++
			case identity.FeatureBytes:
				value.Bytes = append([]byte(nil), value.Bytes...)
				value.Bytes[0]++
			}
			if _, _, err := phoneSignupCreationCommand(owner, phoneSignupCreationCommandFixture(t, changed), plan); err == nil {
				t.Fatal("changed original phone or reserved creation admitted")
			}
		})
	}
	for name, mutate := range map[string]func(*CommandPlan){
		"pending-proof": func(p *CommandPlan) { p.OTP = nil },
		"check-only": func(p *CommandPlan) {
			p.OTP = &OTPAttemptPlan{Mode: OTPCheck, ChallengeID: string(owner.intent.EnrollmentCommandID)}
		},
		"different-original-send": func(p *CommandPlan) { p.OTP = &OTPAttemptPlan{Mode: OTPConsume, ChallengeID: "AwMDAwMDAwMDAwMDAwMDAw"} },
		"capability":              func(p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"new-delivery":            func(p *CommandPlan) { p.Delivery = &DeliveryPlan{} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := plan
			mutate(&changed)
			if _, _, err := phoneSignupCreationCommand(owner, command, changed); err == nil {
				t.Fatal("creation admitted a non-consuming or different proof")
			}
		})
	}
}

func TestPhoneSignupCreationNeverAcceptsVerifiedFlagsOrExistingSubject(t *testing.T) {
	owner, _, _ := phoneSignupCreationFixture(t)
	for name, mutate := range map[string]func(*PhoneSignupCreationIntent){
		"verified-flag":         func(i *PhoneSignupCreationIntent) { i.Identifier.Verified = true },
		"primary-flag":          func(i *PhoneSignupCreationIntent) { i.Identifier.Primary = true },
		"existing-phone":        func(i *PhoneSignupCreationIntent) { i.Identifier.Version++ },
		"foreign-user":          func(i *PhoneSignupCreationIntent) { i.Identifier.UserID = "existing-user" },
		"email":                 func(i *PhoneSignupCreationIntent) { i.Identifier.Kind = identity.IdentifierEmail },
		"missing-original-send": func(i *PhoneSignupCreationIntent) { i.EnrollmentCommandID = "" },
		"noncanonical-phone":    func(i *PhoneSignupCreationIntent) { i.Identifier.CanonicalValue = "0401234567" },
		"missing-normalization": func(i *PhoneSignupCreationIntent) { i.Identifier.NormalizationProfile = "" },
		"feature-record-in-kernel-creation": func(i *PhoneSignupCreationIntent) {
			i.Creation.Binding.RecordID = string(i.Creation.Binding.CommandID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := owner.intent
			mutate(&changed)
			if fields, err := PhoneSignupCreationFields(changed); err == nil || fields != nil {
				t.Fatal("caller-supplied creation state admitted")
			}
		})
	}
	if _, err := json.Marshal(owner.intent); err == nil || strings.Contains(fmt.Sprintf("%+v", owner.intent), owner.intent.Identifier.CanonicalValue) {
		t.Fatal("creation custody disclosed the original phone")
	}
}

func TestPhoneSignupCreationRejectsUnconsumedOrReturnedWorkBeforeMutation(t *testing.T) {
	for _, mode := range []string{"pending", "check-only", "different-proof", "returned", "repeated-creation"} {
		t.Run(mode, func(t *testing.T) {
			owner, spec, plan := phoneSignupCreationFixture(t)
			command := phoneSignupCreationCommandFixture(t, spec)
			frozen := &admittedKernelPlan{binding: spec.Binding, feature: plan.Feature, fingerprint: [32]byte{7}, otp: cloneOTPPlan(plan.OTP),
				lifecycle: plan.Lifecycle, audits: plan.Audits, subjectType: plan.SubjectType,
				contributors: []registeredContributor{{descriptor: owner.domain.repository.Descriptor(), contributor: owner.domain.repository}}}
			w := Work{state: &workState{ctx: t.Context(), binding: spec.Binding, generation: 1, feature: plan.Feature,
				featureInvocation: owner, featureApplying: true, featureApplyCommand: &command, otpCommand: &command,
				lifecycle: &workLifecycle{plan: *plan.Lifecycle}, execution: &domainExecution{reservation: &reservationState{plan: frozen, journal: journalReservation{generation: 1}}}}}
			switch mode {
			case "pending":
				w.state.otpCommand = nil
			case "check-only":
				frozen.otp.Mode = OTPCheck
			case "different-proof":
				frozen.otp.ChallengeID = "AwMDAwMDAwMDAwMDAwMDAw"
			case "returned":
				w.state.featureInvocation = nil
			case "repeated-creation":
				w.state.registrationUser = &identity.User{ID: owner.intent.Identifier.UserID}
			}
			user, err := owner.domain.ApplySignupCreation(t.Context(), w, owner, command)
			if err == nil || user != (identity.User{}) || w.state.failed == nil || w.state.sqlStarted {
				t.Fatal("unconsumed or returned invocation reached creation SQL", err)
			}
		})
	}
}

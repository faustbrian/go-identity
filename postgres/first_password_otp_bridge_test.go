package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

type firstPasswordOTPFeatureProbe struct {
	intent FirstPasswordIntent
}

func (*firstPasswordOTPFeatureProbe) Descriptor() ContributorDescriptor {
	return FirstPasswordRegistration().Contributor
}
func (*firstPasswordOTPFeatureProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{FirstPasswordRegistration().Operation}
}
func (*firstPasswordOTPFeatureProbe) ValidateFeatureCommand(identity.Command, CommandPlan) error {
	return nil
}
func (*firstPasswordOTPFeatureProbe) ApplyFeature(context.Context, Work, identity.Command) (identity.FeatureReceipt, error) {
	return identity.FeatureReceipt{}, nil
}
func (*firstPasswordOTPFeatureProbe) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}
func (*firstPasswordOTPFeatureProbe) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, nil
}
func (p *firstPasswordOTPFeatureProbe) FirstPassword(identity.Command) (FirstPasswordIntent, error) {
	return p.intent, nil
}

type firstPasswordOTPAdmissionProbe struct{ *firstPasswordOTPFeatureProbe }

func (*firstPasswordOTPAdmissionProbe) AdmitFeaturePreparation(context.Context, Work, identity.Command) error {
	return nil
}

func firstPasswordOTPBridgeFixture(t *testing.T, admission bool) (*Coordinator, identity.Command, CommandPlan, FeatureExecutionContributor, *otpExecutionProbe) {
	t.Helper()
	c, _, p := coordinatorFixture(t)
	s := firstPasswordCodecSpec()
	s.Operation = FirstPasswordRegistration().Operation
	s.Binding.OperationID, s.Binding.SchemaID, s.Binding.RecordID = s.Operation.OperationID, s.Operation.SchemaID, "initial-password"
	i := FirstPasswordIntent{
		Credential: identity.CredentialRef{ID: "initial-password", TenantID: s.Binding.TenantID, UserID: s.Binding.UserID, Owner: "identity/password", Kind: identity.CredentialPassword, Version: 1},
		Authority:  UserAuthorityAdmission{UserAuthorityVersion: 7, IdentifierAuthorityVersion: 8, CredentialAuthorityVersion: 9},
	}
	fields, err := FirstPasswordFields(i)
	if err != nil {
		t.Fatal(err)
	}
	s.Fields = append(s.Fields, fields...)
	command := firstPasswordCodecCommand(t, s, firstPasswordCodecHash(t, false), "193847", 17)
	base := &firstPasswordOTPFeatureProbe{intent: i}
	var feature FeatureExecutionContributor = base
	if admission {
		feature = &firstPasswordOTPAdmissionProbe{base}
	}
	otp := &otpExecutionProbe{}
	r, err := NewContributorRegistry([]Contributor{&riskPassiveProbe{registryContributor{p.Contributors[0]}}, &riskPassiveProbe{registryContributor{p.Contributors[1]}}, &riskPassiveProbe{registryContributor{p.Contributors[2]}}, feature, otp})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	_, declared := otpPlanFixture(t)
	p.OTP = declared.OTP
	p.Feature = &FeatureRegistration{Contributor: feature.Descriptor(), Operation: s.Operation}
	p.Contributors = r.Descriptors()
	p.SubjectType = "credential"
	p.Lifecycle = &LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}
	p.Audits[0].EventType = "password.set"
	p.Audits[0].RetentionClass = "protected"
	p.Audits[0].BindingDigest = securityAuditScopeDigest(s.Binding, &s.Operation, p.SubjectType, s.Binding.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	return c, command, p, feature, otp
}

func TestFirstPasswordOTPBridgePreparesOnlyJointConsumingCustody(t *testing.T) {
	c, command, p, _, _ := firstPasswordOTPBridgeFixture(t, true)
	spec, _ := command.PasswordFirstSetFeature()
	prepared, err := c.PrepareOTPReservationPlan(spec.Binding, command, p)
	if err != nil || prepared.Digest == ([32]byte{}) || prepared.OTP == nil || *prepared.OTP != *p.OTP {
		t.Fatal("joint first-password custody cannot enlist original OTP reservation", err)
	}
	p.OTP.ScopeDigest[0]++
	if prepared.OTP.ScopeDigest == p.OTP.ScopeDigest {
		t.Fatal("prepared first-password OTP scope aliases caller input")
	}
	for name, mutate := range map[string]func(*CommandPlan){
		"check-only":      func(p *CommandPlan) { p.OTP.Mode = OTPCheck },
		"wrong-subject":   func(p *CommandPlan) { p.SubjectType = "session" },
		"wrong-operation": func(p *CommandPlan) { p.Feature.Operation.SchemaVersion++ },
		"wrong-owner":     func(p *CommandPlan) { p.Feature.Contributor.Version++ },
		"no-otp":          func(p *CommandPlan) { p.OTP = nil },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, changed, _, _ := firstPasswordOTPBridgeFixture(t, true)
			mutate(&changed)
			if result, err := c.PrepareOTPAttemptPlan(spec.Binding, command, changed); err == nil || result.Digest != ([32]byte{}) {
				t.Fatal("non-consuming or substituted first-password profile admitted")
			}
		})
	}
	plain, _ := identity.NewFeatureCommand(spec)
	code, _ := codeCodecCommand(t, spec, "193847").OneTimeCode()
	codeOnly, err := identity.NewFeatureOneTimeCodeCommand(spec, code)
	if err != nil {
		t.Fatal(err)
	}
	for name, unsupported := range map[string]identity.Command{"scalar": plain, "code-only": codeOnly, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			if result, err := c.PrepareOTPAttemptPlan(spec.Binding, unsupported, prepared); err == nil || result.Digest != ([32]byte{}) {
				t.Fatal("unsupported variant acquired first-password OTP preparation")
			}
		})
	}
}

func TestFirstPasswordOTPBridgeRequiresNativeInputAdmission(t *testing.T) {
	c, command, p, _, _ := firstPasswordOTPBridgeFixture(t, false)
	spec, _ := command.PasswordFirstSetFeature()
	if prepared, err := c.PrepareOTPReservationPlan(spec.Binding, command, p); err == nil || prepared.Digest != ([32]byte{}) {
		t.Fatal("first-password OTP reservation omitted native original-input admission")
	}
}

func TestFirstPasswordOTPBridgeRequiresCompleteOTPExecutionOwner(t *testing.T) {
	c, command, p, _, _ := firstPasswordOTPBridgeFixture(t, true)
	spec, _ := command.PasswordFirstSetFeature()
	entries := make([]Contributor, len(c.registry.state.entries))
	for n, entry := range c.registry.state.entries {
		entries[n] = entry.contributor
	}
	entries[len(entries)-1] = &otpReservationProbe{}
	r, err := NewContributorRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	if prepared, err := c.PrepareOTPReservationPlan(spec.Binding, command, p); err == nil || prepared.Digest != ([32]byte{}) {
		t.Fatal("first-password preparation enlisted OTP reservation without protected execution")
	}
}

func TestFirstPasswordOTPBridgeRejectsGenericExecutionWithoutOTPDeclaration(t *testing.T) {
	c, command, p, _, _ := firstPasswordOTPBridgeFixture(t, true)
	spec, _ := command.PasswordFirstSetFeature()
	p.OTP = nil
	p.Contributors = p.Contributors[:len(p.Contributors)-1]
	if result, err := c.PrepareCommandPlan(spec.Binding, command, p); err == nil || result.Digest != ([32]byte{}) {
		t.Fatal("generic execution dropped original first-password OTP custody")
	}
}

func TestFirstPasswordOTPBridgeLendsScopeAndBearerOnlyWithinExactLiveWork(t *testing.T) {
	c, command, p, feature, otp := firstPasswordOTPBridgeFixture(t, true)
	spec, _ := command.PasswordFirstSetFeature()
	_, _, admitted, err := c.prepareOTPReservation(spec.Binding, command, p)
	if err != nil {
		t.Fatal(err)
	}
	w := Work{state: &workState{ctx: context.Background(), binding: spec.Binding, generation: 3, registry: c.registry.state, feature: p.Feature, lifecycle: &workLifecycle{plan: *p.Lifecycle}, featureInvocation: feature, featureApplying: true, otpCommand: &command}}
	w.state.execution = &domainExecution{coordinator: c, reservation: &reservationState{coordinator: c, plan: admitted, journal: journalReservation{generation: 3}}}
	binding, err := w.OTPConsumption(feature)
	if err != nil || binding.Command != spec.Binding || binding.Plan != *p.OTP || binding.Generation != 3 || binding.PreviousGeneration != 0 || binding.Fingerprint != admitted.fingerprint {
		t.Fatal("checked first-password effect lost original consuming scope", err)
	}
	_, _, expectedBearer, _ := command.PasswordFirstSetCustody()
	for _, phase := range []otpExecutionPhase{otpCheck, otpFinalize} {
		s := &otpExecutionState{reservation: otpReservationState{coordinator: c, work: w, plan: admitted, command: command, owner: otp, active: true}, phase: phase}
		metadata, err := s.commandSpec(otp, phase)
		if err != nil || metadata.Binding != spec.Binding || metadata.Operation != spec.Operation {
			t.Fatal("original first-password scope unavailable to OTP execution owner", err)
		}
		bearer, err := s.sessionToken(otp, phase)
		if err != nil || bearer.Token() != expectedBearer.Token() {
			t.Fatal("original source bearer unavailable to OTP execution owner", err)
		}
		if _, err := s.preAuthCookie(otp, phase); err == nil {
			t.Fatal("source session was relabelled as pre-auth custody")
		}
		if _, err := s.sessionToken(&otpExecutionProbe{}, phase); err == nil {
			t.Fatal("foreign OTP owner borrowed source bearer")
		}
		s.reservation.active = false
		if _, err := s.sessionToken(otp, phase); err == nil {
			t.Fatal("returned OTP handle retained source bearer")
		}
	}
	foreign := &firstPasswordOTPAdmissionProbe{&firstPasswordOTPFeatureProbe{}}
	if _, err := w.OTPConsumption(foreign); err == nil {
		t.Fatal("foreign effect borrowed original consuming scope")
	}
	w.state.featureInvocation = nil
	if _, err := w.OTPConsumption(feature); err == nil {
		t.Fatal("returned feature handle borrowed original consuming scope")
	}
}

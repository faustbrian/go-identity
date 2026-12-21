package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/faustbrian/go-audit"
	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func emailOTPResetPlanFixture(t *testing.T) (identity.FeatureCommandSpec, CommandPlan) {
	t.Helper()
	command, plan, _ := resetPlanFixture(t)
	spec, _ := command.PasswordResetFeature()
	spec.Operation = identity.OTPPasswordResetOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	plan.Feature.Operation = spec.Operation
	plan.Audits[0].EventType = spec.Operation.OperationID
	plan.CommandCounters = nil
	plan.Capability.Purpose = "identity.otp.password-reset"
	plan.OTP = &OTPAttemptPlan{AttemptID: "AwMDAwMDAwMDAwMDAwMDAw", AttemptFingerprint: [32]byte{7}, FingerprintKeyVersion: 1, ChallengeID: "AgICAgICAgICAgICAgICAg", ScopeDigest: [32]byte{8}, DigestKeyVersion: 1, ExpectedVersion: 1, Mode: OTPConsume}
	contributors := make([]ContributorDescriptor, 0, len(plan.Contributors))
	for _, d := range plan.Contributors {
		if d.Owner == "identity/risk/postgres" {
			continue
		}
		if d.Owner == "capability/postgres" {
			contributors = append(contributors, otpDescriptor())
		}
		contributors = append(contributors, d)
	}
	plan.Contributors = contributors
	return spec, plan
}

type emailOTPResetPreparationProbe struct{ phoneResetPreparationProbe }

func (*emailOTPResetPreparationProbe) CredentialReset(command identity.Command) (CredentialResetIntent, error) {
	spec, ok := command.OTPPasswordResetFeature()
	if !ok {
		return CredentialResetIntent{}, invalidCredentialReset()
	}
	return decodeCredentialReset(spec)
}

func emailOTPResetDeclaredOwners(t *testing.T, spec identity.FeatureCommandSpec, plan CommandPlan) (*Coordinator, CommandPlan) {
	t.Helper()
	c, _, _ := coordinatorFixture(t)
	owner := &emailOTPResetPreparationProbe{phoneResetPreparationProbe{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}}
	registry, err := NewContributorRegistry([]Contributor{&Repository{},
		&riskPassiveProbe{registryContributor{plan.Contributors[1]}},
		&phoneResetOutboxProbe{riskPassiveProbe{registryContributor{plan.Contributors[2]}}}, owner,
		&otpExecutionProbe{}, &capabilityExecutionProbe{},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.registry, plan.Contributors = registry, registry.Descriptors()
	kind := audit.ActorService
	if spec.Binding.ActorKind == authorization.SubjectUser {
		kind = audit.ActorHuman
	}
	plan.Audits[0].BindingDigest = securityAuditScopeDigest(spec.Binding, &spec.Operation, plan.SubjectType, spec.Binding.RecordID, kind, "identity-feature-audit-binding-v1")
	return c, plan
}

func emailOTPResetTypedCommands(t *testing.T, spec identity.FeatureCommandSpec) (identity.Command, identity.Command) {
	t.Helper()
	proof, _ := passwordResetCodecProof(t, 1)
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	code, err := auth.NewOneTimeCode("193847")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := primitive.NewSecret([]byte("synthetic-original-reset-password"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Destroy)
	cookie := bearer.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	input, err := identity.NewFeatureOTPPasswordResetInputCommand(spec, secret, proof, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	generated, err := identity.NewFeatureOTPPasswordResetCommand(spec, firstPasswordCodecHash(t, false), proof, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	return input, generated
}

func TestEmailOTPResetOwnerRejectsOrdinaryOTPAndForeignDeclarations(t *testing.T) {
	owner := ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
	for _, operation := range []identity.FeatureOperation{identity.OTPPasswordResetOperation(), identity.OTPPasswordResetRequestOperation()} {
		if !featureContributorOwns(owner, operation) {
			t.Fatal("selected reset is not reserved to its password writer")
		}
		for _, foreign := range []ContributorDescriptor{otpDescriptor(), {Owner: "identity/otp/postgres", ContractID: "identity.password", Version: 1}, {Owner: owner.Owner, ContractID: owner.ContractID, Version: 2}} {
			if featureContributorOwns(foreign, operation) {
				t.Fatal("selected reset accepted foreign native owner")
			}
		}
		operation.SchemaVersion++
		if featureContributorOwns(owner, operation) {
			t.Fatal("future selected reset schema accepted")
		}
	}
}

func TestEmailOTPResetKernelPrerequisiteDoesNotEnableNativeExecution(t *testing.T) {
	spec, plan := emailOTPResetPlanFixture(t)
	input, generated := emailOTPResetTypedCommands(t, spec)
	c, plan := emailOTPResetDeclaredOwners(t, spec, plan)
	for _, command := range []identity.Command{input, generated} {
		if prepared, err := c.PrepareCommandPlan(spec.Binding, command, plan); err == nil || prepared.Feature != nil {
			t.Fatal("generic preparation enabled selected reset")
		}
		if prepared, err := c.PrepareFeaturePreparationPlan(command, plan); err == nil || prepared.Feature != nil {
			t.Fatal("native preparation opened before selected owners are available")
		}
		if prepared, err := c.PrepareOTPReservationPlan(spec.Binding, command, plan); err == nil || prepared.Feature != nil {
			t.Fatal("selected code reserved before native custody bridge exists")
		}
	}
	if _, _, admitted, err := c.prepareRestoredFeature(spec.Binding, generated, plan); err == nil || admitted != nil {
		t.Fatal("retained generation bypassed the closed native bridge")
	}
	if _, ok := otpCommandSpec(generated, plan); ok {
		t.Fatal("generated joint custody fell back to ordinary code custody")
	}
	if !preparationProtected(plan) {
		t.Fatal("selected native preparation was silently enabled")
	}
	if credentialResetSelected(spec.Operation) {
		t.Fatal("canonical reset writer opened before selected native integration")
	}
}

func TestEmailOTPResetRequestDoesNotReuseOrdinaryLinkIssuance(t *testing.T) {
	binding, _, plan := resetIssuanceFixture(t)
	op := identity.OTPPasswordResetRequestOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	plan.Feature.Operation = op
	for _, purpose := range []string{"identity.password.reset-complete", "identity.otp.password-reset"} {
		plan.CapabilityIssuance.Grants[0].Purpose = capability.Purpose(purpose)
		if validResetRecipientIssuance(binding, plan) {
			t.Fatal("selected request borrowed an unsupported native issuer")
		}
	}
}

func TestEmailOTPResetPlanKeepsCapabilityCodeAndCredentialConjunction(t *testing.T) {
	spec, plan := emailOTPResetPlanFixture(t)
	wire, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, plan)
	if err != nil {
		t.Fatal("joint email OTP password reset plan rejected", err)
	}
	restored, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, wire)
	if err != nil || restored.Digest != sha256.Sum256(wire) || restored.OTP == nil || *restored.OTP != *plan.OTP || restored.Capability == nil || *restored.Capability != *plan.Capability || restored.Feature.Operation != spec.Operation {
		t.Fatal("original reset conjunction lost from retained plan", err)
	}
	for name, mutate := range map[string]func(*CommandPlan){
		"no code":                  func(p *CommandPlan) { p.OTP = nil },
		"check only":               func(p *CommandPlan) { p.OTP.Mode = OTPCheck },
		"no capability":            func(p *CommandPlan) { p.Capability = nil },
		"ordinary link":            func(p *CommandPlan) { p.Capability.Purpose = "identity.password.reset-complete" },
		"unknown schema":           func(p *CommandPlan) { p.Feature.Operation.SchemaVersion++ },
		"schema alias":             func(p *CommandPlan) { p.Feature.Operation.SchemaID = "alias" },
		"foreign password writer":  func(p *CommandPlan) { p.Feature.Contributor = otpDescriptor() },
		"missing OTP owner":        func(p *CommandPlan) { p.Contributors[4] = p.Contributors[3] },
		"missing capability owner": func(p *CommandPlan) { p.Contributors = p.Contributors[:len(p.Contributors)-1] },
		"reusable capability":      func(p *CommandPlan) { p.Capability.MaxUses = 2 },
		"missing original proof":   func(p *CommandPlan) { p.Capability.ProofFingerprint = [32]byte{} },
		"weak audit":               func(p *CommandPlan) { p.Audits[0].RetentionClass = "standard" },
		"new issuance":             func(p *CommandPlan) { p.CapabilityIssuance = issuanceTestPlan() },
		"new delivery":             func(p *CommandPlan) { p.Delivery = deliveryTestPlan() },
		"risk substitution":        func(p *CommandPlan) { p.RiskEvidence = &RiskEvidencePlan{} },
		"counter substitution":     func(p *CommandPlan) { p.CommandCounters = &CommandCounterPlan{} },
		"wrong subject":            func(p *CommandPlan) { p.SubjectType = "session" },
		"wrong lifecycle":          func(p *CommandPlan) { p.Lifecycle.EventType = "password.changed.v1" },
	} {
		t.Run(name, func(t *testing.T) {
			s, changed := emailOTPResetPlanFixture(t)
			mutate(&changed)
			if _, err := encodeFeaturePlan(s.Binding, [32]byte{1}, changed); err == nil {
				t.Fatal("partial or relabelled reset plan admitted")
			}
		})
	}
	for i := range wire {
		if _, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, wire[:i]); err == nil {
			t.Fatal("truncated selected reset plan accepted")
		}
	}
	legacy, old, _ := resetPlanFixture(t)
	oldSpec, _ := legacy.PasswordResetFeature()
	oldWire, err := encodeFeaturePlan(oldSpec.Binding, [32]byte{1}, old)
	if err != nil {
		t.Fatal("ordinary link reset changed", err)
	}
	if _, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, oldWire); err == nil {
		t.Fatal("email OTP reset accepted ordinary-link plan")
	}
	if _, err := decodeFeaturePlan(oldSpec.Binding, [32]byte{1}, wire); err == nil {
		t.Fatal("ordinary link reset accepted email-OTP plan")
	}
	changed := bytes.Replace(wire, cborText("identity-email-otp-password-reset-proof-v1"), cborText("identity-phone-password-reset-proof-v1"), 1)
	if _, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, changed); err == nil {
		t.Fatal("foreign selected profile accepted")
	}
}

func FuzzEmailOTPResetPlan(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xa5})
	f.Add([]byte{0xa5, 0x64, 'b', 'a', 's', 'e', 0x41, 0xa9})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65537 {
			return
		}
		spec, plan := emailOTPResetPlanFixture(t)
		if len(data) == 0 {
			var err error
			data, err = encodeFeaturePlan(spec.Binding, [32]byte{1}, plan)
			if err != nil {
				t.Fatal(err)
			}
		}
		parsed, err := decodeFeaturePlan(spec.Binding, [32]byte{1}, data)
		if err != nil {
			return
		}
		canonical, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, parsed)
		if err != nil || !bytes.Equal(canonical, data) || parsed.Digest != sha256.Sum256(data) {
			t.Fatal("selected reset plan admitted noncanonical retained history")
		}
	})
}

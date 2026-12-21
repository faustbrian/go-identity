package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func otpResetRequestIssuanceFixture(t *testing.T) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	b, original, final := resetIssuanceFixture(t)
	op := identity.OTPPasswordResetRequestOperation()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.AnonymousFlowID = "AgICAgICAgICAgICAgICAg"
	original.Feature.Operation = op
	original.Lifecycle = &LifecyclePlan{EventType: "otp.password-reset.requested.v1"}
	original.Audits[0].EventType = op.OperationID
	final.Feature, final.Lifecycle, final.Audits = original.Feature, original.Lifecycle, original.Audits
	final.CapabilityIssuance.Grants[0].Purpose = "identity.otp.password-reset"
	final.Delivery = deliveryTestPlan()
	final.Delivery.Intents[0].Purpose = "otp-password-reset"
	final.Delivery.Intents[0].SubjectID = b.AnonymousFlowID
	final.Delivery.Intents[0].ExpiresAt = final.CapabilityIssuance.Grants[0].ExpiresAt
	final.Contributors = append(final.Contributors, final.Delivery.Contributor)
	return b, original, final
}

func otpResetRequestRecipientFixture(t *testing.T) (*workState, CommandPlan, capability.Payload) {
	t.Helper()
	b, _, final := otpResetRequestIssuanceFixture(t)
	q := RecipientQuery{TenantID: b.TenantID, Kind: identity.IdentifierEmail, CanonicalValue: "Canonical@example.test", Eligibility: RecipientVerified}
	row := recipientRowFixture()
	row.tenant, row.user = string(b.TenantID), string(final.CapabilityIssuance.ResetRecipientUserID)
	r, err := decodeRecipient(q, row, "19", "23")
	if err != nil {
		t.Fatal(err)
	}
	c := CredentialAdmission{Credential: identity.CredentialRef{TenantID: b.TenantID, UserID: r.User.ID, ID: "password", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 5},
		UserAuthorityVersion: r.UserAuthorityVersion, IdentifierAuthorityVersion: r.IdentifierAuthorityVersion, CredentialAuthorityVersion: r.CredentialAuthorityVersion}
	owner := &resetIssuancePhase{operation: final.Feature.Operation}
	s := &workState{binding: b, feature: final.Feature, subjectType: final.SubjectType, lifecycle: &workLifecycle{plan: *final.Lifecycle}, featureInvocation: owner,
		resetRecipient: &resetRecipientAdmission{owner: owner, recipient: r, credential: c}}
	payload := capability.Payload{Operation: "identity.otp.password-reset", Subject: string(r.User.ID), Tenant: string(b.TenantID), Resource: "identity.password/password", CorrelationID: string(b.CommandID), Caveats: map[string]string{
		"password.identifier": string(r.Identifier.ID), "password.identifier-version": strconv.FormatUint(r.Identifier.Version, 10),
		"password.credential-version": "5", "password.credential-authority-version": "23", "password.user-authority-version": "19",
		"password.factor-version": "29", "password.reset-profile": "email-otp-v1", "password.otp.flow": b.AnonymousFlowID,
		"password.otp.challenge": string(b.CommandID), "password.otp.verification-version": strconv.FormatUint(r.Verification.Version, 10),
		"password.otp.policy-version": strconv.FormatUint(b.PolicyVersion, 10), "password.otp.browser-binding": strings.Repeat("01", 32),
	}}
	return s, final, payload
}

func TestOTPResetRequestIssuancePlanPreservesOriginalScopeAndRecovery(t *testing.T) {
	b, original, final := otpResetRequestIssuanceFixture(t)
	before, err := encodeFeaturePlan(b, [32]byte{1}, original)
	if err != nil {
		t.Fatal("original selected request declaration", err)
	}
	if !preparationFinalDeclaration(b, original, final) {
		t.Fatal("selected request cannot retain its generated issuance")
	}
	wire, err := encodeFeaturePlan(b, [32]byte{1}, final)
	if err != nil {
		t.Fatal("selected hidden reset issuance rejected", err)
	}
	final.Digest = sha256.Sum256(wire)
	parsed, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || !reflect.DeepEqual(parsed, final) {
		t.Fatal("retained selected issuance changed", err)
	}
	after, err := encodeFeaturePlan(b, [32]byte{1}, original)
	if err != nil || !bytes.Equal(before, after) || b.UserID != "" {
		t.Fatal("issuance retargeted original anonymous scope", err)
	}
	if passwordResetRequestOperation(final.Feature.Operation) {
		t.Fatal("selected OTP request broadened ordinary privacy/history classification")
	}
	for i := range wire {
		if _, err := decodeFeaturePlan(b, [32]byte{1}, wire[:i]); err == nil {
			t.Fatal("truncated selected issuer declaration accepted")
		}
	}
}

func TestOTPResetRequestIssuanceUsesExactInvocationRecipientEvidence(t *testing.T) {
	s, plan, payload := otpResetRequestRecipientFixture(t)
	if got, err := resetIssuanceSubject(s, plan, payload); err != nil || got != s.resetRecipient.recipient.User.ID {
		t.Fatal("native original recipient cannot stage selected grant", err)
	}
	for name, mutate := range map[string]func(*workState, *capability.Payload){
		"no primary fence":  func(s *workState, _ *capability.Payload) { s.resetRecipient = nil },
		"missing lifecycle": func(s *workState, _ *capability.Payload) { s.lifecycle = nil },
		"foreign invocation": func(s *workState, _ *capability.Payload) {
			s.featureInvocation = &resetIssuancePhase{operation: plan.Feature.Operation}
		},
		"ordinary grant":          func(_ *workState, p *capability.Payload) { p.Operation = "identity.password.reset-complete" },
		"missing selected marker": func(_ *workState, p *capability.Payload) { delete(p.Caveats, "password.reset-profile") },
		"different flow":          func(_ *workState, p *capability.Payload) { p.Caveats["password.otp.flow"] = "AwMDAwMDAwMDAwMDAwMDAw" },
		"different request": func(_ *workState, p *capability.Payload) {
			p.Caveats["password.otp.challenge"] = "AwMDAwMDAwMDAwMDAwMDAw"
		},
		"different verification":  func(_ *workState, p *capability.Payload) { p.Caveats["password.otp.verification-version"] = "99" },
		"different policy":        func(_ *workState, p *capability.Payload) { p.Caveats["password.otp.policy-version"] = "99" },
		"missing browser binding": func(_ *workState, p *capability.Payload) { delete(p.Caveats, "password.otp.browser-binding") },
		"zero factor generation":  func(_ *workState, p *capability.Payload) { p.Caveats["password.factor-version"] = "0" },
		"changed credential":      func(_ *workState, p *capability.Payload) { p.Caveats["password.credential-version"] = "99" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate, p, value := otpResetRequestRecipientFixture(t)
			mutate(candidate, &value)
			if _, err := resetIssuanceSubject(candidate, p, value); err == nil {
				t.Fatal("wrong or incomplete selected evidence accepted")
			}
		})
	}
}

func TestOTPResetRequestIssuanceRejectsWrongSelectedPlans(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"old purpose": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].Purpose = "identity.password.reset-complete"
		},
		"no issuer":      func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance = nil },
		"no target":      func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance.ResetRecipientUserID = "" },
		"reusable grant": func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance.Grants[0].MaxUses = 2 },
		"foreign issuer": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.Contributor.ContractID = "another.issuer"
		},
		"foreign owner": func(_ *identity.CommandBinding, p *CommandPlan) { p.Feature.Contributor = otpDescriptor() },
		"future schema": func(b *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Operation.SchemaVersion++
			b.SchemaVersion++
		},
		"missing flow":        func(b *identity.CommandBinding, _ *CommandPlan) { b.AnonymousFlowID = "" },
		"invalid flow":        func(b *identity.CommandBinding, _ *CommandPlan) { b.AnonymousFlowID = "other-flow" },
		"known subject":       func(b *identity.CommandBinding, _ *CommandPlan) { b.UserID = "existing-user" },
		"record substitution": func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "password" },
		"wrong subject":       func(_ *identity.CommandBinding, p *CommandPlan) { p.SubjectType = "credential" },
		"wrong lifecycle": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.EventType = "password.reset.requested.v1"
		},
		"wrong transition": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.BeforeVersion = 1
			p.Lifecycle.AfterVersion = 2
		},
		"wrong index": func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventIndex = 1 },
		"wrong audit": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Audits[0].EventType = "identity.password.reset-request"
		},
		"weak audit":           func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].RetentionClass = "standard" },
		"consuming capability": func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"consuming OTP":        func(_ *identity.CommandBinding, p *CommandPlan) { p.OTP = &OTPAttemptPlan{} },
		"delivery recipient":   func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery.Intents[0].SubjectID = "existing-user" },
		"delivery purpose":     func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery.Intents[0].Purpose = "password-reset" },
		"late delivery": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Delivery.Intents[0].ExpiresAt = p.CapabilityIssuance.Grants[0].ExpiresAt.Add(time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, _, final := otpResetRequestIssuanceFixture(t)
			mutate(&b, &final)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, final); err == nil {
				t.Fatal("wrong selected issuance plan accepted")
			}
		})
	}
}

func TestOTPResetRequestIssuanceRetentionAndSuppressionKeepExactSelection(t *testing.T) {
	s, plan, payload := otpResetRequestRecipientFixture(t)
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: s.binding, Operation: plan.Feature.Operation})
	if err != nil {
		t.Fatal(err)
	}
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil || !resetRecipientPreparationClaim(q) {
		t.Fatal("selected original request not retained by its existing subject fence", err)
	}
	other := *q.feature
	other.SchemaID = "identity-otp-send-preauth"
	q.feature = &other
	if resetRecipientPreparationClaim(q) {
		t.Fatal("ordinary OTP send borrowed selected recipient retention")
	}
	s.ctx = context.Background()
	s.featurePreparationCommand = &command
	owner := s.featureInvocation.(FeatureExecutionContributor)
	if err := (Work{state: s}).SuppressResetRequestPreparation(context.Background(), owner); err != nil {
		t.Fatal("same native preparation could not suppress its selected recipient", err)
	}
	if s.resetRecipient != nil {
		t.Fatal("suppression retained a selected recipient")
	}
	if _, err := resetIssuanceSubject(s, plan, payload); err == nil {
		t.Fatal("neutral suppressed request retained issuance authority")
	}
}

func TestOTPResetRequestIssuanceSelectsExactNativePreparation(t *testing.T) {
	b, original, _ := otpResetRequestIssuanceFixture(t)
	spec := identity.FeatureCommandSpec{Binding: b, Operation: original.Feature.Operation}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	c, original := emailOTPResetDeclaredOwners(t, spec, original)
	owner := &phoneResetPreparationProbe{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}
	registry, err := NewContributorRegistry([]Contributor{&Repository{},
		&riskPassiveProbe{registryContributor{original.Contributors[1]}},
		&phoneResetOutboxProbe{riskPassiveProbe{registryContributor{original.Contributors[2]}}}, owner,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.registry, original.Contributors = registry, registry.Descriptors()
	original.Audits[0].BindingDigest = securityAuditScopeDigest(b, &spec.Operation, original.SubjectType, featureAuditTargetID(b, spec.Operation), audit.ActorHuman, "identity-feature-audit-binding-v1")
	if _, err := encodeFeaturePlan(b, [32]byte{1}, original); err != nil {
		t.Fatal("original declaration is not otherwise structurally valid", err)
	}
	if prepared, err := c.PrepareFeaturePreparationPlan(command, original); err != nil || prepared.Feature == nil || prepared.Feature.Operation != spec.Operation {
		t.Fatal("exact native selected request preparation remains closed", err)
	}
}

func TestOTPResetRequestIssuanceRejectsUnownedPrimaryReadBeforeSQL(t *testing.T) {
	for name, mutate := range map[string]func(*workState){
		"no lifecycle":      func(s *workState) { s.lifecycle = nil },
		"wrong lifecycle":   func(s *workState) { s.lifecycle.plan.EventType = "password.reset-requested.v1" },
		"different user":    func(s *workState) { s.binding.UserID = "other" },
		"invalid flow":      func(s *workState) { s.binding.AnonymousFlowID = "not-original-preauth" },
		"credential record": func(s *workState) { s.binding.RecordID = "password" },
		"foreign invocation": func(s *workState) {
			s.featureInvocation = &phoneResetPreparationProbe{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, selection := range []bool{false, true} {
				s, plan, _ := otpResetRequestRecipientFixture(t)
				s.ctx = context.Background()
				owner := &phoneResetPreparationProbe{scopeFeatureParticipant{operations: []identity.FeatureOperation{plan.Feature.Operation}}}
				s.featureInvocation = owner
				r, credential := s.resetRecipient.recipient, s.resetRecipient.credential
				mutate(s)
				w := Work{state: s}
				if selection {
					if _, _, _, err := w.SelectResetRecipientCredential(context.Background(), owner, r.Query); err == nil || s.sqlStarted {
						t.Fatal("unowned selected primary read reached SQL")
					}
				} else if _, err := w.RequireResetRecipientCredential(context.Background(), owner, r, credential, true); err == nil || s.sqlStarted {
					t.Fatal("unowned selected credential fence reached SQL")
				}
			}
		})
	}
}

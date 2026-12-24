package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type phoneSuppressedReservationProbe struct{ phoneReservationProbe }

func (*phoneSuppressedReservationProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{(&phoneReservationProbe{}).FeatureOperations()[0], PhonePasswordResetSuppressedRequestOperation()}
}
func (*phoneSuppressedReservationProbe) ValidateFeatureCommand(c identity.Command, p CommandPlan) error {
	s, ok := c.Feature()
	if !ok || s.Operation != PhonePasswordResetSuppressedRequestOperation() || p.RiskEvidence == nil {
		return invalidPlan()
	}
	return nil
}

// suppressedPhoneResetFixture declares the record-free suppressed request:
// bound to the anonymous flow, consuming subjectless initiation evidence.
func suppressedPhoneResetFixture(t *testing.T) (*Coordinator, identity.FeatureCommandSpec, CommandPlan) {
	t.Helper()
	c, _, p := featurePlanFixture(t)
	f := &phoneSuppressedReservationProbe{}
	r, err := NewContributorRegistry([]Contributor{&riskPassiveProbe{registryContributor{p.Contributors[0]}}, &riskPassiveProbe{registryContributor{p.Contributors[1]}}, &riskPassiveProbe{registryContributor{p.Contributors[2]}}, f, &riskReservationProbe{}})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = r
	s := featureCodecSpec()
	s.Operation = PhonePasswordResetSuppressedRequestOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	s.Binding.AnonymousFlowID, s.Binding.UserID, s.Binding.RecordID = "flow-AQEBAQEBAQEBAQEB", "", ""
	p.Feature = &FeatureRegistration{Contributor: f.Descriptor(), Operation: s.Operation}
	p.SubjectType = "otp_request"
	p.Contributors = r.Descriptors()
	p.Audits[0].EventType, p.Audits[0].RetentionClass = "phone.reset", "protected"
	p.Audits[0].BindingDigest = securityAuditScopeDigest(s.Binding, &s.Operation, "otp_request", s.Binding.AnonymousFlowID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	p.Lifecycle = &LifecyclePlan{EventType: PhonePasswordResetSuppressedRequestEvent}
	now := time.Now().UTC().Truncate(time.Microsecond)
	p.RiskEvidence = &RiskEvidencePlan{IssuanceCommandID: "AgICAgICAgICAgICAgICAg", Tenant: string(s.Binding.TenantID), IssuerActor: string(s.Binding.ActorID), Purpose: "phone-password-reset-initiate", Phase: "phone-reset-initiation", RecoveryOperation: s.Operation.OperationID, PolicyVersion: 1, KeyVersion: 1, IntentDigest: [32]byte{2}, ConsumerCommandID: string(s.Binding.CommandID), ConsumerActor: string(s.Binding.ActorID), EvidenceDigest: [32]byte{3}, ProofDigest: [32]byte{4}, Signature: [32]byte{5}, IssuedAt: now, CheckedAt: now.Add(time.Nanosecond), ExpiresAt: now.Add(time.Minute)}
	return c, s, p
}

func TestSuppressedPhoneResetRequestPlanIsAdmitted(t *testing.T) {
	c, s, p := suppressedPhoneResetFixture(t)
	command := featureCodecCommand(t, s)
	prepared, err := c.PrepareCommandPlan(s.Binding, command, p)
	if err != nil || prepared.RiskEvidence == nil || prepared.RiskEvidence.Subject != "" {
		t.Fatal("suppressed phone reset request rejected", err)
	}
	// Replay and recovery decode the frozen plan.
	q, _ := prepareClaim(command, c.keys.retained[1])
	fp := claimFingerprint(c.keys.retained[1], q.canonical)
	wire, err := encodeFeaturePlan(s.Binding, fp, prepared)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeFeaturePlan(s.Binding, fp, wire)
	if err != nil || decoded.RiskEvidence == nil || *decoded.RiskEvidence != *prepared.RiskEvidence || decoded.Digest != prepared.Digest || *decoded.Lifecycle != *prepared.Lifecycle {
		t.Fatal("suppressed plan did not round-trip", err)
	}
}

// A well-formed delivery or reset grant, which the wrappers would strip
// before validating the base, is refused on the suppressed request.
func TestSuppressedPhoneResetRequestRefusesWrappedEffects(t *testing.T) {
	_, _, real := otpResetRequestIssuanceFixture(t)
	c, s, p := suppressedPhoneResetFixture(t)
	command := featureCodecCommand(t, s)
	q, _ := prepareClaim(command, c.keys.retained[1])
	fp := claimFingerprint(c.keys.retained[1], q.canonical)
	for name, change := range map[string]func(*CommandPlan){
		"delivery": func(p *CommandPlan) {
			p.Delivery = real.Delivery
			p.Contributors = append(p.Contributors, real.Delivery.Contributor)
		},
		"issuance": func(p *CommandPlan) {
			issuance := *real.CapabilityIssuance
			issuance.Grants = append([]CapabilityPlan(nil), real.CapabilityIssuance.Grants...)
			issuance.ResetRecipientUserID = ""
			issuance.Grants[0].Purpose = "identity.phone.password-reset-complete"
			p.CapabilityIssuance = &issuance
			p.Contributors = append(p.Contributors, issuance.Contributor)
		},
		"capability": func(p *CommandPlan) { p.Capability = &CapabilityPlan{} },
	} {
		candidate := p
		candidate.Contributors = append([]ContributorDescriptor(nil), p.Contributors...)
		change(&candidate)
		if _, err := encodeFeaturePlan(s.Binding, fp, candidate); err == nil {
			t.Error(name, "admitted on the suppressed request")
		}
	}
}

// Subjectless initiation evidence is never admitted for a user-bound request.
func TestUserBoundPhoneResetRequestRefusesSubjectlessEvidence(t *testing.T) {
	c, command, p := riskReservationFixture(t, &riskReservationProbe{})
	s, _ := command.Feature()
	p.RiskEvidence.Subject = ""
	if _, err := c.PrepareCommandPlan(s.Binding, command, p); err == nil {
		t.Fatal("user-bound request admitted subjectless evidence")
	}
}

func TestSuppressedPhoneResetRequestPlanStaysClosed(t *testing.T) {
	for name, change := range map[string]func(*identity.FeatureCommandSpec, *CommandPlan){
		"evidence subject": func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.RiskEvidence.Subject = "user-1" },
		"no evidence":      func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.RiskEvidence = nil },
		"completion phase": func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.RiskEvidence.Phase = "phone-reset-completion" },
		"otp.sent.v1 lifecycle": func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.Lifecycle = &LifecyclePlan{EventType: "otp.sent.v1"}
		},
		"challenge subject": func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.SubjectType = "otp_challenge" },
		"other schema": func(s *identity.FeatureCommandSpec, p *CommandPlan) {
			s.Operation.SchemaID += "-x"
			p.Feature.Operation.SchemaID += "-x"
		},
	} {
		c, s, p := suppressedPhoneResetFixture(t)
		cp := *p.RiskEvidence
		p.RiskEvidence = &cp
		change(&s, &p)
		s.Binding.SchemaID = s.Operation.SchemaID
		command, err := identity.NewFeatureCommand(s)
		if err != nil {
			t.Fatal(name, err)
		}
		if _, err := c.PrepareCommandPlan(s.Binding, command, p); err == nil {
			t.Error(name, "admitted")
		}
	}
}

// A user binding cannot carry the suppressed operation at all.
func TestSuppressedPhoneResetRequestRefusesAUser(t *testing.T) {
	_, s, _ := suppressedPhoneResetFixture(t)
	s.Binding.UserID = "user-1"
	if _, err := identity.NewFeatureCommand(s); err == nil {
		t.Fatal("suppressed request bound to a user")
	}
}

func TestPhoneResetRequestsMayJournalSendLimited(t *testing.T) {
	for _, op := range []identity.FeatureOperation{(&phoneReservationProbe{}).FeatureOperations()[0], PhonePasswordResetSuppressedRequestOperation()} {
		if !OTPSendLimitedOperation(op) || !featureFailureCodeAllowed(op, FeatureFailureOTPSendLimited) {
			t.Fatal("phone reset request cannot journal a send-limited refusal", op.SchemaID)
		}
	}
	real := (&phoneReservationProbe{}).FeatureOperations()[0]
	if !otpSendLimitedActor(real, identity.CommandBinding{ActorKind: authorization.SubjectServiceAccount, UserID: "user-1"}) || !otpSendLimitedSubject(real, "otp_challenge", identity.CommandBinding{UserID: "user-1"}) {
		t.Fatal("real phone reset send-limited scope")
	}
	suppressed := PhonePasswordResetSuppressedRequestOperation()
	if !otpSendLimitedActor(suppressed, identity.CommandBinding{ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: "flow"}) || otpSendLimitedActor(suppressed, identity.CommandBinding{ActorKind: authorization.SubjectServiceAccount, UserID: "user-1"}) || !otpSendLimitedSubject(suppressed, "otp_request", identity.CommandBinding{AnonymousFlowID: "flow"}) {
		t.Fatal("suppressed phone reset send-limited scope")
	}
}

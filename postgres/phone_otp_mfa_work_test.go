package postgres

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	codeauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

type phoneOTPMFAValidationParticipant struct {
	outputPreparationParticipant
	otpExecutionProbe
	expected  identity.Command
	challenge MFAContinuationPlan
}

func phoneOTPMFAWorkFixture(t *testing.T) (Work, *phoneOTPMFAValidationParticipant, capability.Payload) {
	t.Helper()
	b, p := phoneOTPMFAPlanFixture(t)
	command := phoneOTPMFACommand(t, b, p)
	owner := &phoneOTPMFAValidationParticipant{expected: command, challenge: *p.MFAContinuation}
	owner.operations = []identity.FeatureOperation{p.Feature.Operation}
	frozen := &admittedKernelPlan{binding: b, feature: p.Feature, lifecycle: p.Lifecycle, fingerprint: [32]byte{7}, otp: cloneOTPPlan(p.OTP), mfaContinuation: cloneMFAContinuationPlan(p.MFAContinuation), issuance: cloneCapabilityIssuancePlan(p.CapabilityIssuance), subjectType: p.SubjectType}
	for _, d := range p.Contributors {
		frozen.contributors = append(frozen.contributors, registeredContributor{descriptor: d})
	}
	w := Work{state: &workState{issuableUser: func(context.Context, identity.TenantID, string) error { return nil }, ctx: t.Context(), binding: b, generation: 1, feature: p.Feature, lifecycle: &workLifecycle{plan: *p.Lifecycle}, featureInvocation: owner, featureApplying: true, otpCommand: &command, issuance: &workIssuance{plan: cloneCapabilityIssuancePlan(p.CapabilityIssuance)}, execution: &domainExecution{reservation: &reservationState{plan: frozen, journal: journalReservation{generation: 1}}}}}
	m := p.MFAContinuation
	payload := capability.Payload{ID: string(m.ID), Subject: string(m.UserID), Tenant: string(b.TenantID), Operation: "identity.mfa.complete", Resource: "mfa/continuations/" + string(m.ID), IssuedAt: m.IssuedAt, NotBefore: m.IssuedAt, ExpiresAt: m.ExpiresAt, Caveats: map[string]string{"mfa.profile": "identity-mfa-continuation-v1", "mfa.scope": hex.EncodeToString(m.ScopeDigest[:])}}
	return w, owner, payload
}

func TestPhoneOTPMFAChildRequiresCheckedSameGenerationApply(t *testing.T) {
	for _, mode := range []string{"current", "unchecked", "foreign", "returned", "admission", "closed", "wrong generation", "missing child", "wrong child", "foreign correlation"} {
		t.Run(mode, func(t *testing.T) {
			w, _, payload := phoneOTPMFAWorkFixture(t)
			switch mode {
			case "unchecked":
				w.state.otpCommand = nil
			case "foreign":
				if scope, err := w.PhoneOTPMFAChallenge(&phoneOTPMFAValidationParticipant{}); err == nil || scope != (MFAContinuationPlan{}) {
					t.Fatal("foreign native owner borrowed original challenge")
				}
				return
			case "returned":
				w.state.featureInvocation = nil
			case "admission":
				w.state.featureApplying = false
			case "closed":
				w.state.closed = true
			case "wrong generation":
				w.state.generation++
			case "missing child":
				w.state.execution.reservation.plan.issuance = nil
			case "wrong child":
				payload.ID = "other"
			case "foreign correlation":
				payload.CorrelationID = "other"
			}
			payload.Version, payload.Issuer, payload.Audiences, payload.MaxUses = 1, "https://identity.example.test", []string{"identity"}, 1
			grant := recordGrantAt(t, payload, "phone-otp-mfa-child", capability.DefaultLimits(), payload.IssuedAt)
			issuer := &issuancePlanProbe{}
			w.state.issuance.plan.Grants[0].ProofFingerprint = grant.EnvelopeDigest()
			if frozen := w.state.execution.reservation.plan.issuance; frozen != nil {
				frozen.Grants[0].ProofFingerprint = grant.EnvelopeDigest()
			}
			w.state.issuance.staged, w.state.issuance.grants = make([]bool, 1), make([]capability.Grant, 1)
			for i, entry := range w.state.execution.reservation.plan.contributors {
				if entry.descriptor == issuer.Descriptor() {
					w.state.execution.reservation.plan.contributors[i].contributor = issuer
				}
			}
			err := w.StageCapabilityIssuanceFor(issuer, 0, grant)
			if mode == "current" {
				if err != nil || !w.state.issuance.staged[0] {
					t.Fatal("checked original OTP could not select its same-Work child", err)
				}
			} else if err == nil || w.state.issuance.staged[0] {
				t.Fatal("unchecked or foreign Work staged continuation authority")
			}
		})
	}
}

func (*phoneOTPMFAValidationParticipant) Descriptor() ContributorDescriptor { return otpDescriptor() }
func (*phoneOTPMFAValidationParticipant) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, nil
}
func (*phoneOTPMFAValidationParticipant) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}
func (p *phoneOTPMFAValidationParticipant) ValidatePhoneOTPMFAChallenge(command identity.Command, m MFAContinuationPlan) error {
	if command != p.expected || m != p.challenge {
		return invalidPlan()
	}
	return nil
}

func phoneOTPMFACommand(t *testing.T, b identity.CommandBinding, p CommandPlan) identity.Command {
	t.Helper()
	code, err := codeauth.NewOneTimeCode("123456")
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureOneTimeCodePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: p.Feature.Operation}, code, auth.NewBearerCredential(strings.Repeat("A", 43)))
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestPhoneOTPMFAPreparesOneOriginalConsumingOwnerAndChild(t *testing.T) {
	c, _, _ := coordinatorFixture(t)
	b, p := phoneOTPMFAPlanFixture(t)
	command := phoneOTPMFACommand(t, b, p)
	owner := &phoneOTPMFAValidationParticipant{expected: command, challenge: *p.MFAContinuation}
	owner.operations = []identity.FeatureOperation{p.Feature.Operation}
	registry, err := NewContributorRegistry([]Contributor{&Repository{}, &riskPassiveProbe{registryContributor{p.Contributors[1]}}, &riskPassiveProbe{registryContributor{p.Contributors[2]}}, owner, &issuancePlanProbe{}})
	if err != nil {
		t.Fatal(err)
	}
	c.registry, p.Contributors = registry, registry.Descriptors()
	seed, err := securityMutationAudit(t.Context(), b, 0, 0, time.Now().UTC().Truncate(time.Microsecond), "committed", p.Audits[0].EventType, p.SubjectType, b.AnonymousFlowID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	p.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(b, p.Feature.Operation, p.SubjectType, seed)
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := c.PrepareOTPReservationPlan(b, command, p)
	if err != nil || frozen.MFAContinuation == nil || frozen.CapabilityIssuance == nil || frozen.OTP == nil {
		t.Fatal("exact native OTP owner cannot prepare original MFA child", err)
	}
	owner.challenge.FactorVersion++
	if _, err := c.PrepareOTPReservationPlan(b, command, p); err == nil {
		t.Fatal("native original-scope rejection ignored")
	}
}

func TestPhoneOTPMFAHistoryRequiresCommittedOriginalCaller(t *testing.T) {
	b, p := phoneOTPMFAPlanFixture(t)
	claim := claimRequest{commandID: b.CommandID, tenant: b.TenantID, purpose: b.OperationID, safeFields: commandSafeFields(b, &p.Feature.Operation), feature: &p.Feature.Operation}
	fp := [32]byte{1}
	wire, err := encodeFeaturePlan(b, fp, p)
	if err != nil {
		t.Fatal(err)
	}
	body, err := encodeJournalResult(claim, identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: p.Feature.Operation}})
	if err != nil {
		t.Fatal(err)
	}
	state, class, version := "committed", "committed", int32(1)
	now := time.Now().UTC().Truncate(time.Microsecond)
	observed := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields, fingerprint: fp[:], state: &state, until: &now, now: now, plan: wire, resultVersion: &version, class: &class, result: body}
	c, _, _ := coordinatorFixture(t)
	c.queryPolicy = &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	c.commandRead = func(context.Context, identity.CommandID) (commandObservation, error) { return observed, nil }
	q, caller := queryInputs(b)
	scope, record, present, err := c.QueryPhoneOTPMFAChallenge(t.Context(), q, caller)
	if err != nil || !present || scope != *p.MFAContinuation || record.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original committed phone challenge not recovered", err)
	}
	observed.resultVersion, observed.class, observed.result = nil, nil, nil
	state = "pending"
	scope, record, present, err = c.QueryPhoneOTPMFAChallenge(t.Context(), q, caller)
	if err != nil || !present || scope != (MFAContinuationPlan{}) || record.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("pending phone primary disclosed continuation", err)
	}
	caller.Request.Subject.ID = "foreign"
	if scope, _, _, err := c.QueryPhoneOTPMFAChallenge(t.Context(), q, caller); err == nil || scope != (MFAContinuationPlan{}) {
		t.Fatal("foreign caller disclosed phone challenge")
	}
}

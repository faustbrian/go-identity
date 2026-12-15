package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

// Kernel-only successful staging fixture: it does not assert OTP verification,
// persisted account creation or native outbox durability. Those remain the
// genuine consuming-command integration witness's responsibility.
func phoneSignupCreationLifecycleFixture(t *testing.T) (Work, identity.Identifier, time.Time) {
	t.Helper()
	owner, spec, plan := phoneSignupCreationFixture(t)
	command := phoneSignupCreationCommandFixture(t, spec)
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	record, err := securityMutationAudit(t.Context(), spec.Binding, 0, 1, at, "committed", "identity.identifier.verify",
		"authentication_attempt", string(spec.Binding.CommandID), "protected", true)
	if err != nil {
		t.Fatal("original anonymous verification audit", err)
	}
	user := identity.User{ID: owner.intent.Identifier.UserID, TenantID: spec.Binding.TenantID, Status: identity.StatusActive, Version: 1}
	frozen := &admittedKernelPlan{binding: spec.Binding, feature: plan.Feature, fingerprint: [32]byte{7}, otp: cloneOTPPlan(plan.OTP),
		lifecycle: plan.Lifecycle, audits: plan.Audits, subjectType: plan.SubjectType}
	w := Work{state: &workState{ctx: t.Context(), binding: spec.Binding, generation: 1, feature: plan.Feature,
		subjectType: plan.SubjectType, registrationUser: &user, otpCommand: &command,
		audits: &workAudits{records: []audit.Record{record}, staged: []bool{true}}, lifecycle: &workLifecycle{plan: *plan.Lifecycle},
		execution: &domainExecution{reservation: &reservationState{plan: frozen}}}}
	return w, owner.intent.Identifier, at
}

func TestPhoneSignupCreationLifecycleAttributesVerifiedPhoneToCreatedAccount(t *testing.T) {
	w, identifier, at := phoneSignupCreationLifecycleFixture(t)
	original := w.state.binding
	if err := w.StageLifecycle(0, at); err != nil {
		t.Fatal("successful verified-phone lifecycle staging", err)
	}
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 {
		t.Fatal("verified-phone lifecycle snapshot", err)
	}
	event := events[0]
	if event.EventType != "identifier.verified.v1" || event.SubjectType != "identifier" || event.SubjectID != string(identifier.ID) ||
		event.UserID != identifier.UserID || event.BeforeVersion != 0 || event.AfterVersion != 1 ||
		event.TenantID != original.TenantID || event.CommandID != original.CommandID || event.OccurredAt != at {
		t.Fatal("verified-phone lifecycle omitted the actual account or identifier")
	}
	if w.state.binding != original || original.UserID != "" || original.AnonymousFlowID == "" {
		t.Fatal("lifecycle attribution rewrote original anonymous command authority")
	}
	record := w.state.audits.records[0]
	if record.Action() != "identity.identifier.verify" || record.Subject().Type() != "authentication_attempt" || record.Subject().ID() != string(original.CommandID) {
		t.Fatal("lifecycle attribution replaced original protected verification audit")
	}
}

func TestPhoneSignupCreationLifecycleIncludesDeterministicAccountCreation(t *testing.T) {
	w, identifier, at := phoneSignupCreationLifecycleFixture(t)
	if err := w.StageLifecycle(0, at); err != nil {
		t.Fatal(err)
	}
	reader, ok := any(w).(interface {
		StagedPhoneSignupCreationLifecycle() (StagedLifecycle, error)
	})
	if !ok {
		t.Fatal("successful phone signup has no same-Work account creation lifecycle")
	}
	created, err := reader.StagedPhoneSignupCreationLifecycle()
	if err != nil || created.EventType != "user.created.v1" || created.SubjectType != "user" ||
		created.SubjectID != string(identifier.UserID) || created.UserID != identifier.UserID || created.EventIndex != 1 ||
		created.BeforeVersion != 0 || created.AfterVersion != 1 || created.OccurredAt != at ||
		created.CommandID != w.state.binding.CommandID || created.TenantID != w.state.binding.TenantID || created.OperationID != "identity.phone.verify" {
		t.Fatal("account creation lifecycle did not retain original command and created user", err)
	}
	primary, err := w.StagedLifecycle()
	if err != nil || created.ID == "" || created.ID == primary[0].ID {
		t.Fatal("account and identifier lifecycle identities collide", err)
	}
	again, err := reader.StagedPhoneSignupCreationLifecycle()
	if err != nil || again != created {
		t.Fatal("reading original creation staging duplicated or changed its effect", err)
	}
}

func TestPhoneSignupCreationLifecycleRejectsMissingCreationAndForeignScope(t *testing.T) {
	for _, missing := range []string{"uncreated-account", "foreign-account", "missing-original-command", "different-identifier-profile", "no-secondary-index", "closed-work"} {
		t.Run(missing, func(t *testing.T) {
			w, _, at := phoneSignupCreationLifecycleFixture(t)
			switch missing {
			case "uncreated-account":
				w.state.registrationUser = nil
			case "foreign-account":
				w.state.registrationUser.ID = "different-account"
			case "missing-original-command":
				w.state.otpCommand = nil
			case "different-identifier-profile":
				registration := *w.state.feature
				registration.Operation = phoneVerificationOperation()
				w.state.feature = &registration
			case "no-secondary-index":
				w.state.lifecycle.plan.EventIndex = ^uint16(0)
			case "closed-work":
				w.state.closed = true
			}
			if err := w.StageLifecycle(w.state.lifecycle.plan.EventIndex, at); err == nil {
				reader, ok := any(w).(interface {
					StagedPhoneSignupCreationLifecycle() (StagedLifecycle, error)
				})
				if !ok {
					t.Fatal("missing phone account lifecycle authority guard")
				}
				if event, err := reader.StagedPhoneSignupCreationLifecycle(); err == nil || event != (StagedLifecycle{}) {
					t.Fatal("incomplete/foreign creation produced an account lifecycle")
				}
			}
		})
	}
}

func TestPhoneSignupCreationLifecycleRetainsExactOriginalAuditBinding(t *testing.T) {
	for name, change := range map[string]func(*audit.RecordInput){
		"tenant":      func(record *audit.RecordInput) { record.Context.TenantID = "other-tenant" },
		"actor":       func(record *audit.RecordInput) { record.Actor.ID = "other-actor" },
		"correlation": func(record *audit.RecordInput) { record.Context.CorrelationID = "other-correlation" },
		"policy":      func(record *audit.RecordInput) { record.Policy.PolicyID = "other-policy" },
		"attempt": func(record *audit.RecordInput) {
			record.Subject.ID = "other-attempt"
			record.Attributes["aggregate.id"] = "other-attempt"
		},
		"action": func(record *audit.RecordInput) { record.Action = "identity.user.create" },
	} {
		t.Run(name, func(t *testing.T) {
			w, _, at := phoneSignupCreationLifecycleFixture(t)
			if err := w.StageLifecycle(0, at); err != nil {
				t.Fatal(err)
			}
			w.state.audits.records[0] = changedAudit(t, w.state.audits.records[0], change, "", true)
			if events, err := w.StagedLifecycle(); err == nil || events != nil {
				t.Fatal("created-account attribution accepted a different original audit binding")
			}
		})
	}
}

func TestPhoneSignupCreationLifecyclePairsOnlyOriginalCreatedTuple(t *testing.T) {
	for name, change := range map[string]func(*StagedLifecycle){
		"account":          func(event *StagedLifecycle) { event.UserID = "other-account" },
		"identifier":       func(event *StagedLifecycle) { event.SubjectID = "other-phone" },
		"subject":          func(event *StagedLifecycle) { event.SubjectType = "authentication_attempt" },
		"command":          func(event *StagedLifecycle) { event.CommandID = "AgICAgICAgICAgICAgICAg" },
		"creation-version": func(event *StagedLifecycle) { event.AfterVersion = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			w, _, at := phoneSignupCreationLifecycleFixture(t)
			if err := w.StageLifecycle(0, at); err != nil {
				t.Fatal(err)
			}
			change(w.state.lifecycle.record)
			if events, err := w.StagedLifecycle(); err == nil || events != nil {
				t.Fatal("original anonymous audit accepted a different created account or phone")
			}
		})
	}
}

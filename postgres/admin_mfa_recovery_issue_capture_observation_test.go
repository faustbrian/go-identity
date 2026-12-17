package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type captureObservationNative struct{ scopeFeatureParticipant }

func (*captureObservationNative) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func captureObservationCoordinator(t *testing.T, original identity.Command, observed commandObservation, key [32]byte) (*Coordinator, authorization.DecisionContext) {
	t.Helper()
	spec, _ := original.Feature()
	native := &captureObservationNative{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}
	registry, err := NewContributorRegistry([]Contributor{native})
	if err != nil {
		t.Fatal(err)
	}
	_, caller := queryInputs(spec.Binding)
	c := &Coordinator{registry: registry, maximumDuration: time.Second, keys: claimKeys{current: 3, retained: map[uint32][32]byte{2: key, 3: {4}}}}
	c.queryPolicy = &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		if dc.Request.Action != authorization.Action(spec.Operation.OperationID) || dc.Request.Subject.ID != authorization.SubjectID(spec.Binding.ActorID) || dc.Request.Resource.ID != authorization.ResourceID(spec.Binding.UserID) {
			t.Fatal("current query policy did not receive original capture scope")
		}
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	c.commandRead = func(ctx context.Context, id identity.CommandID) (commandObservation, error) {
		if _, ok := ctx.Deadline(); !ok || id != spec.Binding.CommandID {
			t.Fatal("native observation lost bounded exact primary read")
		}
		return observed, nil
	}
	return c, caller
}

func TestObserveIssueApprovalCaptureUsesCurrentAuthorizationAndOriginalRetainedKey(t *testing.T) {
	_, original, observed, _, key := originalRecoveryIssueApprovalFixture(t)
	c, caller := captureObservationCoordinator(t, original, observed, key)
	result, err := c.ObserveAdminMFARecoveryIssueApprovalCapture(t.Context(), original, caller)
	spec, _ := original.Feature()
	if err != nil || result.Binding != spec.Binding || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || *result.Feature != (identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}) || result.AuditEventID != "audit-original" {
		t.Fatal("exact committed original capture denied or changed", err)
	}
	delete(c.keys.retained, 2)
	if out, err := c.ObserveAdminMFARecoveryIssueApprovalCapture(t.Context(), original, caller); err == nil || out.Outcome != identity.CommitOutcomeInvalid {
		t.Fatal("new current key substituted for missing original retained key")
	}
}

func TestObserveIssueApprovalCaptureDenialAndReadFailureDoNotDiscloseHistory(t *testing.T) {
	for _, mode := range []string{"deny", "policy error", "policy revision", "foreign caller", "missing", "read error"} {
		t.Run(mode, func(t *testing.T) {
			_, original, observed, _, key := originalRecoveryIssueApprovalFixture(t)
			c, caller := captureObservationCoordinator(t, original, observed, key)
			reads := 0
			c.commandRead = func(context.Context, identity.CommandID) (commandObservation, error) {
				reads++
				if mode == "missing" {
					return commandObservation{}, pgx.ErrNoRows
				}
				if mode == "read error" {
					return commandObservation{}, errors.New("unavailable")
				}
				return observed, nil
			}
			c.queryPolicy.Authorization = queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
				if mode == "policy error" {
					return authorization.Decision{}, errors.New("policy unavailable")
				}
				if mode == "deny" {
					return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
				}
				if mode == "policy revision" {
					return authorization.Decision{Outcome: authorization.Allow, Revision: 8}, nil
				}
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			})
			if mode == "foreign caller" {
				caller.Request.Subject.ID = "other"
			}
			out, err := c.ObserveAdminMFARecoveryIssueApprovalCapture(t.Context(), original, caller)
			if err == nil || out.Outcome != identity.CommitOutcomeInvalid || reads != 1 {
				t.Fatal("denied/absent/unavailable capture disclosed history or changed bounded read shape")
			}
		})
	}
}

func TestObserveIssueApprovalCaptureRejectsRefreshedMetadataAndNonCommittedHistory(t *testing.T) {
	for name, mutate := range map[string]func(*commandObservation){
		"retired":          func(o *commandObservation) { o.retired = true },
		"pending":          func(o *commandObservation) { s := "pending"; o.state = &s },
		"unknown":          func(o *commandObservation) { o.state = nil },
		"aborted":          func(o *commandObservation) { s := "aborted"; o.state = &s },
		"no retained plan": func(o *commandObservation) { o.plan = nil },
		"wrong purpose":    func(o *commandObservation) { o.purpose = "identity.mfa.admin-reset-approval" },
	} {
		t.Run(name, func(t *testing.T) {
			_, original, observed, _, key := originalRecoveryIssueApprovalFixture(t)
			mutate(&observed)
			c, caller := captureObservationCoordinator(t, original, observed, key)
			if result, err := c.ObserveAdminMFARecoveryIssueApprovalCapture(t.Context(), original, caller); err == nil || result.Outcome != identity.CommitOutcomeInvalid {
				t.Fatal("noncommitted/other history became committed capture")
			}
		})
	}
	_, original, observed, _, key := originalRecoveryIssueApprovalFixture(t)
	c, caller := captureObservationCoordinator(t, original, observed, key)
	spec, _ := original.Feature()
	for i := range spec.Fields {
		if spec.Fields[i].Name == "admin.mfa.recovery.issue.approval.capture.digest" {
			spec.Fields[i].Value.Bytes[0] ^= 1
		}
	}
	refreshed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := c.ObserveAdminMFARecoveryIssueApprovalCapture(t.Context(), refreshed, caller); err == nil || result.Outcome != identity.CommitOutcomeInvalid {
		t.Fatal("refreshed epoch/cutoff digest authenticated against original keyed history")
	}
}

func TestObserveIssueApprovalCaptureRequiresClosedProtectedPlanAndReceipt(t *testing.T) {
	for _, profile := range []string{"reset event", "wrong subject", "unprotected audit", "wrong receipt generation"} {
		_, original, observed, plan, key := originalRecoveryIssueApprovalFixture(t)
		spec, _ := original.Feature()
		claim, err := prepareClaim(original, key)
		if err != nil {
			t.Fatal(err)
		}
		if profile == "wrong receipt generation" {
			observed.result, err = encodeJournalResult(claim, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-original", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 1, AfterVersion: 2}})
		} else {
			// Use a retained-row fixture. The production writer correctly
			// rejects these shapes before a journal row can be written.
			var originalText, unexpectedText string
			switch profile {
			case "reset event":
				originalText, unexpectedText = plan.Lifecycle.EventType, "factor.reset_approval_recorded.v1"
			case "wrong subject":
				originalText, unexpectedText = plan.SubjectType, "mfa_reset_approval"
			case "unprotected audit":
				originalText, unexpectedText = plan.Audits[0].RetentionClass, "ordinary"
			}
			old := cborText(originalText)
			if bytes.Count(observed.plan, old) != 1 {
				t.Fatal("expected one original stored field", profile)
			}
			observed.plan = bytes.Replace(observed.plan, old, cborText(unexpectedText), 1)
		}
		if err != nil {
			t.Fatal(err)
		}
		c, caller := captureObservationCoordinator(t, original, observed, key)
		if out, err := c.ObserveAdminMFARecoveryIssueApprovalCapture(t.Context(), original, caller); err == nil || out.Outcome != identity.CommitOutcomeInvalid {
			t.Fatal("alternate capture declaration or receipt accepted", profile)
		}
	}
}

func TestObserveIssueApprovalCaptureRejectsWrongOperationWithoutRecoveryOrMutation(t *testing.T) {
	_, original, observed, _, key := originalRecoveryIssueApprovalFixture(t)
	c, caller := captureObservationCoordinator(t, original, observed, key)
	_, resetCapture, _, _, _ := originalResetApprovalReceiptFixture(t)
	if _, err := c.ObserveAdminMFARecoveryIssueApprovalCapture(t.Context(), resetCapture, caller); err == nil {
		t.Fatal("reset approval observation substituted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.ObserveAdminMFARecoveryIssueApprovalCapture(ctx, original, caller); err == nil {
		t.Fatal("cancelled observation accepted")
	}
	if _, err := (*Coordinator)(nil).ObserveAdminMFARecoveryIssueApprovalCapture(t.Context(), original, caller); err == nil {
		t.Fatal("missing owning coordinator accepted")
	}
}

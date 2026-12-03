package identity

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
)

// The optional durable-owner boundary needs the original unsigned session and
// full intent; generic recovery deliberately cannot reconstruct those inputs.
type privacyIntentRecoveryOwner struct {
	*privacyServiceOwner
	intent        PrivacyExportRequestCommand
	privacyCalls  int
	panicRecovery bool
	modifyInput   bool
}

func (o *privacyIntentRecoveryOwner) Recover(context.Context, RecoveryQuery) (CommandResult, error) {
	o.recover++
	return CommandResult{}, InvalidInputError{Field: "generic_privacy_recovery"}
}

func (o *privacyIntentRecoveryOwner) RecoverPrivacyExport(ctx context.Context, intent PrivacyExportRequestCommand) (CommandResult, error) {
	o.privacyCalls++
	o.intent = intent
	if o.panicRecovery {
		panic("private owner failure")
	}
	if o.cancel != nil {
		o.cancel()
	}
	if o.modifyInput {
		intent.Projections[0].ProjectionID = PrivacyExportStagedSubjectV1
	}
	return o.receipt, o.err
}

func TestPrivacyServiceRecoveryOwnerCannotChangeReceiptExpectation(t *testing.T) {
	s, r, legacy := privacyServiceFixture(t)
	s.uow = &privacyIntentRecoveryOwner{privacyServiceOwner: legacy, modifyInput: true}
	got, err := s.Recover(t.Context(), PrivacyExportRecoveryRequest{Intent: r.Intent, ActorScope: r.ActorScope})
	if err != nil || got.CommitOutcome != CommitOutcomeCommitted || got.ExportID != legacy.receipt.PrivacyExport.Snapshot.ExportID {
		t.Fatal("owner-local changes affected the original receipt expectation", err)
	}
}

func TestPrivacyServiceRecoveryDispatchesFrozenUnsignedIntent(t *testing.T) {
	s, r, legacy := privacyServiceFixture(t)
	owner := &privacyIntentRecoveryOwner{privacyServiceOwner: legacy}
	s.uow = owner
	want := r.Intent
	want.Projections = slices.Clone(r.Intent.Projections)
	s.caps = nil // Recovery must not verify or reconstruct an expired proof.
	s.policy.policy.authorize = queryDecisionFunc(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		r.Intent.Projections[0].ProjectionID = PrivacyExportStagedSubjectV1
		return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
	})

	got, err := s.Recover(context.Background(), PrivacyExportRecoveryRequest{Intent: r.Intent, ActorScope: r.ActorScope})
	if err != nil || got.CommitOutcome != CommitOutcomeCommitted || got.ExportID != legacy.receipt.PrivacyExport.Snapshot.ExportID || got.Status != PrivacyExportQueued {
		t.Fatal("original unsigned recovery did not disclose its queued result", got.CommitOutcome, err)
	}
	if !reflect.DeepEqual(owner.intent, want) || owner.intent.Proof.Payload().ID != "" {
		t.Fatal("owner did not receive the exact frozen unsigned intent")
	}
	if owner.privacyCalls != 1 || owner.recover != 0 || owner.execute != 0 {
		t.Fatal("recovery dispatched more than once or reached the wrong owner", owner.privacyCalls, owner.recover, owner.execute)
	}
}

func TestPrivacyServiceRecoveryIntentDispatchRetainsRootAdmission(t *testing.T) {
	for _, mode := range []string{"invalid-intent", "signed-intent", "wrong-policy", "other-human", "service-actor", "other-tenant", "policy-denied", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			s, r, legacy := privacyServiceFixture(t)
			owner := &privacyIntentRecoveryOwner{privacyServiceOwner: legacy}
			s.uow = owner
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			wantInvalid := false
			switch mode {
			case "invalid-intent":
				r.Intent.SessionVersion = 0
				wantInvalid = true
			case "signed-intent":
				grant, err := s.caps.Verify(ctx, r.Proof, capability.Purpose(privacyExportRequestOperation), s.config.ProofAudience)
				if err != nil {
					t.Fatal(err)
				}
				r.Intent.Proof = grant
				wantInvalid = true
			case "wrong-policy":
				r.Intent.Binding.PolicyVersion++
				wantInvalid = true
			case "other-human":
				r.ActorScope.Request.Subject.ID = "other-human"
			case "service-actor":
				r.ActorScope.Request.Subject.Kind = authorization.SubjectServiceAccount
			case "other-tenant":
				r.ActorScope.Request.Tenant = "other-tenant"
				wantInvalid = true
			case "policy-denied":
				s.policy.policy.authorize = queryDecisionFunc(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
					return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
				})
			case "cancelled":
				cancel()
			}
			s.caps = nil

			got, err := s.Recover(ctx, PrivacyExportRecoveryRequest{Intent: r.Intent, ActorScope: r.ActorScope})
			var invalid InvalidInputError
			var forbidden ForbiddenError
			if mode == "cancelled" {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation lost precedence", err)
				}
			} else if wantInvalid {
				if !errors.As(err, &invalid) {
					t.Fatal("invalid unsigned intent lost precedence", err)
				}
			} else if !errors.As(err, &forbidden) {
				t.Fatal("current self authorization lost precedence", err)
			}
			if got.CommitOutcome != CommitOutcomeUnknown || got.ExportID != "" || got.Status != "" || owner.privacyCalls != 0 || owner.recover != 0 || owner.execute != 0 {
				t.Fatal("denied recovery reached an owner or disclosed data", got.CommitOutcome, owner.privacyCalls, owner.recover, owner.execute)
			}
		})
	}
}

func TestPrivacyServiceRecoveryIntentDispatchPreservesObservationFailures(t *testing.T) {
	for _, mode := range []string{"transport", "cancelled", "invalid-receipt", "panic", "not-committed", "conflict", "in-progress", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			s, r, legacy := privacyServiceFixture(t)
			owner := &privacyIntentRecoveryOwner{privacyServiceOwner: legacy}
			s.uow, s.caps = owner, nil
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := CommitOutcomeCommitted
			switch mode {
			case "transport":
				owner.err = errors.New("private transport failure")
			case "cancelled":
				owner.cancel = cancel
			case "invalid-receipt":
				owner.receipt.PrivacyExport.Snapshot.Digest[0]++
				want = CommitOutcomeUnknown
			case "panic":
				owner.panicRecovery = true
				want = CommitOutcomeUnknown
			default:
				want = map[string]CommitOutcome{"not-committed": CommitOutcomeNotCommitted, "conflict": CommitOutcomeConflict, "in-progress": CommitOutcomeInProgress, "unknown": CommitOutcomeUnknown}[mode]
				owner.receipt.Outcome = want
				owner.receipt.PrivacyExport, owner.receipt.AuditEventID = nil, ""
				if want == CommitOutcomeInProgress {
					owner.receipt.RetryAfter = time.Second
				}
			}

			got, err := s.Recover(ctx, PrivacyExportRecoveryRequest{Intent: r.Intent, ActorScope: r.ActorScope})
			if err == nil || got.CommitOutcome != want || got.ExportID != "" || got.Status != "" {
				t.Fatal("recovery failure changed the known outcome or disclosed data", got.CommitOutcome, err)
			}
			if owner.privacyCalls != 1 || owner.recover != 0 || owner.execute != 0 {
				t.Fatal("failed recovery fell back or retried", owner.privacyCalls, owner.recover, owner.execute)
			}
		})
	}
}

func TestPrivacyServiceRequestStillAuthorizesBeforeProofWithRecoveryOwner(t *testing.T) {
	s, r, legacy := privacyServiceFixture(t)
	owner := &privacyIntentRecoveryOwner{privacyServiceOwner: legacy}
	s.uow, s.caps = owner, nil
	r.ActorScope.Request.Subject.ID = "other-human"
	r.Proof = capability.Proof{}

	got, err := s.Request(context.Background(), r)
	var denied ForbiddenError
	if !errors.As(err, &denied) || got.CommitOutcome != CommitOutcomeNotCommitted || got.ExportID != "" || owner.privacyCalls != 0 || owner.recover != 0 || owner.execute != 0 {
		t.Fatal("request bypassed current self authorization before proof", got.CommitOutcome, err)
	}
}

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestPrivacyArchiveHoldAdmissionStopsBeforeCommandPreparation(t *testing.T) {
	_, original := mfaCompletionMappingProfile(t, false, true)
	actor, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	clock := &issueTestClock{now: actor.IssuedAt.Add(time.Second)}
	lookupKey, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	actor.Lookup, err = token.Digest(lookupKey, string(actor.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(7, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	state, err := proof.Digest(csrfKey, session.CSRFBinding{TenantID: actor.TenantID, SessionID: actor.SessionID, SessionVersion: actor.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFAAndCSRF(actor, original.MFAAuthentication(), state)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := session.NewSessionService(lastMethodPrimary(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
		return session.SessionObservation{Session: record, Current: actor.Authority, Active: true,
			ReadStartedAt: clock.now, ValidUntil: clock.now.Add(20 * time.Second)}, nil
	}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: actor.Audience, Clock: clock,
		MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookupKey}})
	if err != nil {
		t.Fatal(err)
	}
	subjectID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	subject := identity.UserID(subjectID)
	key, err := identity.NewIdempotencyKey([]byte("archive-hold-native-test"))
	if err != nil {
		t.Fatal(err)
	}
	request := PrivacyArchiveHoldRequest{Source: session.GetRequest{TenantID: actor.TenantID, Credential: credential},
		Subject: subject, CSRF: proof, Key: key, ExpectedVersion: 1, Reason: "reviewed"}
	for _, held := range []bool{true, false} {
		operation := kernel.PrivacyArchiveHoldPlaceRegistration().Operation
		if !held {
			operation = kernel.PrivacyArchiveHoldReleaseRegistration().Operation
		}
		t.Run(operation.OperationID, func(t *testing.T) {
			for _, mode := range []string{"policy-denied", "quota-denied", "cancelled"} {
				t.Run(mode, func(t *testing.T) {
					checked, admitted := false, false
					policy := issueDecision(func(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
						if c.Request.Action != authorization.Action(operation.OperationID) || c.Request.Resource.ID != authorization.ResourceID(subject) {
							t.Fatal("request history was reached after rejected admission")
						}
						checked = true
						if mode == "policy-denied" {
							return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
						}
						return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
					})
					owner := &PrivacyArchiveHoldAdministrator{source: primary, config: PrivacyArchiveHoldAdministratorConfig{
						Source:      SessionServiceConfig{Validation: session.ServiceConfig{Clock: clock}},
						Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second},
						RequestKeys: kernel.RequestKeyConfig{Policy: kernel.CommandQueryPolicy{Authorization: policy}},
						CSRF:        csrfKey, PolicyVersion: 9, Reasons: []string{"reviewed"},
					}}
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					denied := errors.New("test admission denied")
					result, callErr := owner.ChangeWithAdmission(ctx, request, held, func(window context.Context, user identity.UserID) error {
						deadline, hasDeadline := window.Deadline()
						outerDeadline, _ := ctx.Deadline()
						if !checked || admitted || user != actor.UserID || !hasDeadline || deadline.After(outerDeadline) {
							t.Fatal("quota did not receive the authorized actor and original bounded request")
						}
						admitted = true
						if mode == "cancelled" {
							cancel()
							return nil
						}
						return denied
					})
					if result.Outcome != identity.CommitOutcomeInvalid || result.Binding.CommandID != "" || !checked {
						t.Fatal("expected target policy validation without a command outcome", callErr)
					}
					var forbidden identity.ForbiddenError
					switch mode {
					case "policy-denied":
						if admitted || !errors.As(callErr, &forbidden) {
							t.Fatal("unauthorized requests must not charge the budget", callErr)
						}
					case "quota-denied":
						if !admitted || !errors.Is(callErr, denied) {
							t.Fatal("quota denial did not stop the native command", callErr)
						}
					case "cancelled":
						if !admitted || !errors.Is(callErr, context.Canceled) {
							t.Fatal("cancelled admission did not stop the native command", callErr)
						}
					}
				})
			}
		})
	}
}

func TestPrivacyArchiveHoldOriginalWindowKeepsEarliestDeadline(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name        string
		observation time.Duration
		password    time.Duration
		totp        time.Duration
		parent      time.Duration
		want        time.Duration
	}{
		{"observation", 5 * time.Second, 15 * time.Second, 12 * time.Second, 20 * time.Second, 5 * time.Second},
		{"password", 10 * time.Second, 4 * time.Second, 12 * time.Second, 20 * time.Second, 4 * time.Second},
		{"totp", 10 * time.Second, 15 * time.Second, 3 * time.Second, 20 * time.Second, 3 * time.Second},
		{"parent", 10 * time.Second, 15 * time.Second, 12 * time.Second, 2 * time.Second, 2 * time.Second},
		{"exclusive expiration", 0, 15 * time.Second, 12 * time.Second, 20 * time.Second, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parent, cancel := context.WithDeadline(t.Context(), now.Add(tt.parent))
			defer cancel()
			ctx, done, err := archiveHoldOriginalWindow(parent, now, now.Add(tt.observation), now.Add(tt.password), now.Add(tt.totp))
			if tt.want == 0 {
				var denied identity.ForbiddenError
				if ctx != nil || done != nil || !errors.As(err, &denied) {
					t.Fatal("an elapsed cutoff admitted archive I/O")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer done()
			deadline, ok := ctx.Deadline()
			if target := now.Add(tt.want); !ok || deadline.Before(target) || deadline.After(target.Add(time.Second)) {
				t.Fatal("archive deadline did not preserve the earliest original cutoff", deadline)
			}
		})
	}
}

func TestPrivacyArchiveHoldRejectsCanceledFenceAcknowledgement(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	called := false
	p := privacyArchiveHoldPhase{owner: &PrivacyArchiveHoldAdministrator{config: PrivacyArchiveHoldAdministratorConfig{
		Fence: func(context.Context, identity.TenantID, identity.UserID, uint64, bool) error {
			called = true
			cancel()
			return nil
		},
	}}}
	if err := p.transitionFence(ctx, false); !called || !errors.Is(err, context.Canceled) {
		t.Fatal("a callback returning after deadline cancellation acknowledged release", err)
	}
}

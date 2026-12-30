package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// Preparing a recovery issue actor refuses each missing or mismatched
// input alone as invalid input, and a complete input reaches the context
// check, so a cancelled context is reported as cancelled.
func TestAdminMFARecoveryIssueActorPrepareRefusesEachInvalidInput(t *testing.T) {
	intent := recoveryIssueActorIntentFixture(t)
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	source := &AdminMFARecoveryIssueActorSource{sessions: &session.SessionService{}}
	request := session.GetRequest{TenantID: intent.Spec().TenantID, Credential: cookie}
	if _, err := source.prepare(cancelled, intent, request, session.CSRFToken{}, adminMFARecoveryIssueAction); !errors.Is(err, context.Canceled) {
		t.Fatal("a complete input did not reach the context check", err)
	}
	var missing context.Context
	for name, prepare := range map[string]func() error{
		"a missing context": func() error {
			_, err := source.prepare(missing, intent, request, session.CSRFToken{}, adminMFARecoveryIssueAction)
			return err
		},
		"a missing source": func() error {
			_, err := (*AdminMFARecoveryIssueActorSource)(nil).prepare(cancelled, intent, request, session.CSRFToken{}, adminMFARecoveryIssueAction)
			return err
		},
		"a missing session reader": func() error {
			_, err := (&AdminMFARecoveryIssueActorSource{}).prepare(cancelled, intent, request, session.CSRFToken{}, adminMFARecoveryIssueAction)
			return err
		},
		"an invalid intent": func() error {
			_, err := source.prepare(cancelled, mfa.AdminMFARecoveryIssueIntent{}, request, session.CSRFToken{}, adminMFARecoveryIssueAction)
			return err
		},
		"a bearer credential": func() error {
			_, err := source.prepare(cancelled, intent, session.GetRequest{TenantID: request.TenantID, Credential: bearer}, session.CSRFToken{}, adminMFARecoveryIssueAction)
			return err
		},
		"another tenant": func() error {
			_, err := source.prepare(cancelled, intent, session.GetRequest{TenantID: "foreign", Credential: cookie}, session.CSRFToken{}, adminMFARecoveryIssueAction)
			return err
		},
	} {
		if err := prepare(); !errors.Is(err, session.ErrInvalidInput) {
			t.Fatal("preparing the actor accepted", name, err)
		}
	}
}

// A prepared actor with a source checks its Work, so a zero Work is
// refused as invalid Work rather than as a forbidden actor; a missing
// context, actor or source is forbidden.
func TestAdminMFARecoveryIssueActorRequireCurrentChecksWork(t *testing.T) {
	actor := AdminMFARecoveryIssueActor{state: &adminMFARecoveryIssueActorState{source: &AdminMFARecoveryIssueActorSource{}}}
	var invalid identity.InvalidInputError
	if err := actor.RequireCurrent(context.Background(), kernel.Work{}, nil, identity.Command{}); !errors.As(err, &invalid) {
		t.Fatal("a prepared actor did not reach its Work check", err)
	}
	var missing context.Context
	for name, err := range map[string]error{
		"a missing context": actor.RequireCurrent(missing, kernel.Work{}, nil, identity.Command{}),
		"a missing actor":   AdminMFARecoveryIssueActor{}.RequireCurrent(context.Background(), kernel.Work{}, nil, identity.Command{}),
		"a missing source":  AdminMFARecoveryIssueActor{state: &adminMFARecoveryIssueActorState{}}.RequireCurrent(context.Background(), kernel.Work{}, nil, identity.Command{}),
	} {
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) {
			t.Fatal("the actor was not forbidden with", name, err)
		}
	}
}

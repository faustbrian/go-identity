package session_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

func TestTeamSelectionBindsPreferenceWithoutChangingSession(t *testing.T) {
	spec := sessionSpec(t)
	source, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	binding := issueBinding(spec)
	op := session.TeamSelectionOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	selection := session.ActiveTeamSelection{
		TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: session.SessionVersion(spec.Version),
		OrganizationID: "org-a", TeamID: "team-a",
	}
	clear := selection
	clear.OrganizationID, clear.TeamID = "", ""
	for _, want := range []session.ActiveTeamSelection{selection, clear} {
		command, err := session.NewTeamSelectionCommand(binding, source, want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := command.Bindings()
		if err != nil || got.Selection != want || got.Source != source || got.Binding != binding {
			t.Fatal("preference did not keep its exact original command and session", err)
		}
		lifetime, err := source.Lifetime(spec.IssuedAt)
		if err != nil || command.ValidateAt(spec.IssuedAt) != nil || command.ValidateAt(lifetime.ExpiresAt) == nil {
			t.Fatal("preference ignored or renewed the source lifetime", err)
		}
	}
	for _, adjust := range []func(*session.ActiveTeamSelection){
		func(s *session.ActiveTeamSelection) { s.OrganizationID = "" },
		func(s *session.ActiveTeamSelection) { s.TeamID = "" },
		func(s *session.ActiveTeamSelection) { s.TeamID = "bad team" },
		func(s *session.ActiveTeamSelection) { s.TenantID = "other-tenant" },
		func(s *session.ActiveTeamSelection) { s.SessionID = "other-session" },
		func(s *session.ActiveTeamSelection) { s.SessionVersion++ },
	} {
		bad := selection
		adjust(&bad)
		if got, err := session.NewTeamSelectionCommand(binding, source, bad); !errors.Is(err, session.ErrInvalidSessionCommand) || got != (session.TeamSelectionCommand{}) {
			t.Fatal("inexact preference accepted", err)
		}
	}
	otherActor := binding
	otherActor.ActorID = "other-user"
	if _, err := session.NewTeamSelectionCommand(otherActor, source, selection); !errors.Is(err, session.ErrInvalidSessionCommand) {
		t.Fatal("preference accepted a different actor", err)
	}
	after, err := source.Bindings()
	if err != nil || after != spec {
		t.Fatal("preference changed the source session or its authority vector", err)
	}
}

func TestTeamSelectionDoesNotTreatAnExistingOrganizationScopeAsAHint(t *testing.T) {
	spec := sessionSpec(t)
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.ActiveOrganizationID = "org-a"
	vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{
		ScopeKey: "organization:" + string(spec.TenantID) + ":org-a", Version: 2,
	}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	source, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	binding := issueBinding(spec)
	op := session.TeamSelectionOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	selection := session.ActiveTeamSelection{
		TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: session.SessionVersion(spec.Version),
		OrganizationID: "org-a", TeamID: "team-a",
	}
	if _, err := session.NewTeamSelectionCommand(binding, source, selection); err != nil {
		t.Fatal("selection within original organization scope failed", err)
	}
	selection.OrganizationID = "org-b"
	if _, err := session.NewTeamSelectionCommand(binding, source, selection); !errors.Is(err, session.ErrInvalidSessionCommand) {
		t.Fatal("selection crossed the current session's organization scope", err)
	}
}

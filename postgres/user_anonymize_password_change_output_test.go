package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizePasswordChangeOutputRequiresExactBoundedCommand(t *testing.T) {
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	scope := UserAnonymizeCascadeScope{}
	selection := UserAnonymizePasswordChangeOutputSelection{}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		command identity.CommandID
	}{
		{"no context", nil, command},
		{"no deadline", context.WithoutCancel(t.Context()), command},
		{"invalid command", bounded, "not-a-command"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StageUserAnonymizePasswordChangeOutputErasure(tc.ctx, nil, scope, tc.command, selection)
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if got != (UserAnonymizePasswordChangeOutputResult{}) || !ok || invalid.Field != "user_anonymize_password_change_output" {
				t.Fatal("an unbounded or ambiguous request reached the store", err)
			}
		})
	}
	cancel()
	got, err := StageUserAnonymizePasswordChangeOutputErasure(bounded, nil, scope, command, selection)
	if !errors.Is(err, context.Canceled) || got != (UserAnonymizePasswordChangeOutputResult{}) {
		t.Fatal("cancellation did not stop the request before store access", err)
	}
}

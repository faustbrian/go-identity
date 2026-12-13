package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeTOTPURIOutputRequiresBoundedOriginal(t *testing.T) {
	original, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, test := range []struct {
		name     string
		ctx      context.Context
		original identity.CommandID
	}{
		{"nil context", nil, original},
		{"unbounded context", context.WithoutCancel(t.Context()), original},
		{"invalid reveal command", bounded, "invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := StageUserAnonymizeTOTPURIOutputErasure(test.ctx, nil, UserAnonymizeCascadeScope{}, test.original, UserAnonymizeTOTPURIOutputSelection{})
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "user_anonymize_totp_uri_output" || got != (UserAnonymizeTOTPURIOutputResult{}) {
				t.Fatal("an unbounded or ambiguous request accessed the borrowing transaction", err)
			}
		})
	}
	cancel()
	got, err := StageUserAnonymizeTOTPURIOutputErasure(bounded, nil, UserAnonymizeCascadeScope{}, original, UserAnonymizeTOTPURIOutputSelection{})
	if !errors.Is(err, context.Canceled) || got != (UserAnonymizeTOTPURIOutputResult{}) {
		t.Fatal("cancellation did not precede storage", err)
	}
}

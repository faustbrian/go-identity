package mfapostgres

import (
	"context"
	"errors"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestRequireOAuthLocaleSessionFactorsContext(t *testing.T) {
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := RequireOAuthLocaleSessionFactors(nil, kernel.Work{}, nil, session.Session{}); err == nil {
		t.Fatal("nil context admitted locale factor authority")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequireOAuthLocaleSessionFactors(ctx, kernel.Work{}, nil, session.Session{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled locale guard lost cancellation", err)
	}
	if err := RequireOAuthLocaleSessionFactors(t.Context(), kernel.Work{}, nil, session.Session{}); err == nil {
		t.Fatal("missing original session admitted locale factor authority")
	}
}

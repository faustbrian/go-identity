package anonymouspostgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Only an explicit Deny at the bound revision is a definite upgrade denial;
// outages are unavailable and stale or inapplicable decisions stay retryable.
func TestUpgradeDecisionFailureSeparatesDenyFromOutage(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name     string
		decision authorization.Decision
		err      error
		want     error
	}{
		{"allow", authorization.Decision{Outcome: authorization.Allow, Revision: 7}, nil, nil},
		{"deny", authorization.Decision{Outcome: authorization.Deny, Revision: 7}, nil, identity.ProofDeniedError{}},
		{"outage", authorization.Decision{}, errors.New("private diagnostic"), identity.UnavailableError{}},
		{"stale deny", authorization.Decision{Outcome: authorization.Deny, Revision: 6}, nil, identity.ForbiddenError{}},
		{"not applicable", authorization.Decision{Outcome: authorization.NotApplicable, Revision: 7}, nil, identity.ForbiddenError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := upgradeDecisionFailure(ctx, tc.decision, tc.err, 7); got != tc.want {
				t.Fatal("unexpected decision class", got)
			}
		})
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got := upgradeDecisionFailure(cancelled, authorization.Decision{Outcome: authorization.Deny, Revision: 7}, nil, 7); !errors.Is(got, context.Canceled) {
		t.Fatal("cancellation became a denial", got)
	}
}

// The public error set stays closed: a bare definite denial is ForbiddenError,
// a wrapped one is unavailable.
func TestSigninPublicErrorClosesProofDenial(t *testing.T) {
	if got := signinPublicError(t.Context(), identity.ProofDeniedError{}); got != (identity.ForbiddenError{}) {
		t.Fatal("bare proof denial was not forbidden", got)
	}
	if got := signinPublicError(t.Context(), fmt.Errorf("private: %w", identity.ProofDeniedError{})); got != (identity.UnavailableError{}) {
		t.Fatal("wrapped proof denial escaped redaction", got)
	}
}

package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The replay normalisation returns, for each class commandReceipt reports,
// the error the original attempt's Abort returned.
func TestReplayClassErrorEqualsTheOriginalAbortError(t *testing.T) {
	for _, cause := range []error{
		identity.ForbiddenError{},
		identity.ConflictError{},
		context.Canceled,
		context.DeadlineExceeded,
		errors.New("dependency"),
	} {
		_, _, _, original := abortClassification(cause)
		receipt := original
		if errors.As(original, new(identity.ConflictError)) {
			receipt = identity.ConflictError{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}
		}
		if got := replayClassError(receipt); !errors.Is(got, original) {
			t.Fatalf("receipt %#v replays %#v, original %#v", receipt, got, original)
		}
	}
	// A typed feature failure keeps its exact code; it is not collapsed into
	// the conflict it unwraps to.
	for _, code := range []FeatureFailureCode{FeatureFailureAdminDeleteSoleOwner, FeatureFailureAdminDeleteOwnershipUnbounded, FeatureFailurePrecondition} {
		var typed TypedFeatureFailureError
		if got := replayClassError(featureFailureError(code)); !errors.As(got, &typed) || typed.Code != code {
			t.Fatal("typed feature failure lost its code", code, got)
		}
	}
	if got := replayClassError(PreparationDeniedError{}); !errors.As(got, new(PreparationDeniedError)) {
		t.Fatal("preparation denial changed", got)
	}
}

func TestTerminalReplayErrorRefusesAnUnusableCoordinator(t *testing.T) {
	var c *Coordinator
	if err := c.TerminalReplayError(t.Context(), identity.CommandBinding{}); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal(err)
	}
}

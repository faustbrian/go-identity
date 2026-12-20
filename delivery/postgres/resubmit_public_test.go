package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/delivery"
	postgres "github.com/faustbrian/go-identity/delivery/postgres"
)

func TestPublicResubmissionRejectsInvalidOwners(t *testing.T) {
	for _, worker := range []*postgres.Worker{nil, {}} {
		if claim, err := worker.Resubmit(context.Background(), "synthetic-intent-0001", 1); !errors.Is(err, delivery.ErrInvalidInput) || claim.Claimed {
			t.Fatal("invalid worker acquired replacement invocation", err)
		}
	}
	for _, queue := range []*postgres.Queue{nil, {}} {
		if claim, err := queue.Resubmit(context.Background(), "synthetic-intent-0001", 1); !errors.Is(err, delivery.ErrInvalidInput) || claim.Claimed {
			t.Fatal("invalid queue acquired replacement invocation", err)
		}
	}
}

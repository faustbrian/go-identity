package postgres_test

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

func ExampleNewCanonicalFamilyCacheInvalidator() {
	// Borrow the initialized graph's primary and actual configured positive
	// cache; their owner closes them only after all consumer calls complete.
	var primary *database.Pool
	var selected sessionpg.SessionFamilyCacheInvalidator
	consumer, err := sessionpg.NewCanonicalFamilyCacheInvalidator(primary,
		sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, selected)
	if err != nil {
		return
	}
	// Read the exact committed event from the existing trusted transport.
	// Never reconstruct publication from a family ID and a claimed version.
	var committed identity.LifecycleEnvelopeV1
	progress, err := consumer.Invalidate(context.Background(), committed)
	if err != nil || progress.CheckpointVersion != 1 {
		return
	}
	// Confirmation describes positive-cache discard, not current authentication,
	// cascade closure or an extension of the original session validity.

	// Output:
}

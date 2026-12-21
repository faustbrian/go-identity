package postgres_test

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

func ExampleNewCanonicalSessionCacheInvalidator() {
	// Supply the initialized graph's primary pool and selected positive cache.
	// Their owner closes them only after all consumer calls finish.
	var primary *database.Pool
	var selectedCache sessionpg.SessionCacheInvalidator
	consumer, err := sessionpg.NewCanonicalSessionCacheInvalidator(primary,
		sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, selectedCache)
	if err != nil {
		return
	}
	// Read this exact event from the existing trusted lifecycle transport.
	// Never mint an event or rebuild it from an ID and claimed version.
	var committedEvent identity.LifecycleEnvelopeV1
	progress, err := consumer.Invalidate(context.Background(), committedEvent)
	if err != nil || progress.CheckpointVersion != 1 {
		// Reconcile unknown outcomes with Status or retry of this exact event
		// against the same projection, never a new command.
		return
	}
	// This confirms projection invalidation only, not authentication, cascade
	// closure or a renewed session validity deadline.
}

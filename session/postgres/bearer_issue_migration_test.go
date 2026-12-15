package postgres

import (
	"context"
	"testing"
)

func TestBearerAliasMigrationRequiresExplicitPermanentAllocation(t *testing.T) {
	for _, source := range []BearerAliasMigrationSource{{}, {Schema: "public", Version: 3300}, {Schema: "session_store"}} {
		if _, err := source.Load(context.Background()); err == nil {
			t.Fatal("invalid alias migration admitted")
		}
	}
	source := BearerAliasMigrationSource{Schema: "session_store", Version: 3300}
	if history, err := source.Load(context.Background()); err != nil || len(history) != 1 {
		t.Fatal("explicit additive alias migration", err)
	}
}

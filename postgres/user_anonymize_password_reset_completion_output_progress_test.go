package postgres

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePasswordResetCompletionOutputProgressRejectsUnboundedOrZeroWork(t *testing.T) {
	var work UserAnonymizePasswordResetCompletionOutputProgressWork
	if got, err := work.Current(); err == nil || got != (UserAnonymizePasswordResetCompletionOutputProgress{}) {
		t.Fatal("zero work disclosed progress", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if got, err := work.Advance(ctx, "", "", true); err == nil || got != (UserAnonymizePasswordResetCompletionOutputProgress{}) {
		t.Fatal("zero work accepted exhaustion", err)
	}
	for _, call := range []context.Context{nil, context.WithoutCancel(t.Context()), ctx} {
		got, err := LockUserAnonymizePasswordResetCompletionOutputProgress(call, nil, UserAnonymizeCascadeScope{}, UserAnonymizePasswordResetCompletionOutputSelection{})
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
			t.Fatal("unbounded or absent transaction reached progress storage", err)
		}
		if _, err := got.Current(); err == nil {
			t.Fatal("invalid admission returned usable progress work")
		}
	}
	cancel()
	if _, err := LockUserAnonymizePasswordResetCompletionOutputProgress(ctx, nil, UserAnonymizeCascadeScope{}, UserAnonymizePasswordResetCompletionOutputSelection{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation did not stop progress admission", err)
	}
}

func TestUserAnonymizePasswordResetCompletionOutputProgressMigrationRejectsInvalidAllocation(t *testing.T) {
	for _, source := range []UserAnonymizePasswordResetCompletionOutputProgressMigrationSource{
		{}, {Version: 1}, {Version: 2, ValidationVersion: 2},
		{Version: migrations.Version(math.MaxInt64), ValidationVersion: migrations.Version(math.MaxUint64)},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("an invalid migration allocation supplied executable history")
		}
	}
	source := UserAnonymizePasswordResetCompletionOutputProgressMigrationSource{Version: 15, ValidationVersion: 16}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context supplied executable history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration loading supplied executable history", err)
	}
}

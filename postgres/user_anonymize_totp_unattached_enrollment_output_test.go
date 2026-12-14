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

func TestTOTPUnattachedEnrollmentOutputRequiresBoundedNativeOwner(t *testing.T) {
	c, tx, _, original := passwordChangeRetirementFixture(t)
	for _, ctx := range []context.Context{nil, context.Background()} {
		got, err := c.StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(ctx, tx, signupMaterialScope(), original, UserAnonymizeTOTPEnrollmentOutputSelection{}, nil)
		if got != 0 || !errors.As(err, new(identity.InvalidInputError)) || tx.calls != 0 {
			t.Fatal("unbounded staging reached original custody", got, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := c.StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(ctx, tx, signupMaterialScope(), original, UserAnonymizeTOTPEnrollmentOutputSelection{}, nil)
	if got != 0 || !errors.As(err, new(identity.InvalidInputError)) || tx.calls != 0 {
		t.Fatal("missing native owner reached original custody", got, err)
	}
}

func TestTOTPUnattachedEnrollmentOutputMigrationAllocation(t *testing.T) {
	for _, source := range []UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource{
		{}, {Version: 4, ValidationVersion: 4}, {Version: 4, ValidationVersion: 3},
		{Version: 4, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid allocation returned schema history")
		}
	}
	source := UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource{Version: 4, ValidationVersion: 5}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context returned history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration returned history", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != 4 || history[1].Version() != 5 {
		t.Fatal("expansion and separate validation missing", err)
	}
	for _, step := range history {
		if step.DownSQL() != "" {
			t.Fatal("irreversible output disposition gained destructive down history")
		}
	}
}

func TestTOTPUnattachedEnrollmentOutputStorageRequiresBoundedTransaction(t *testing.T) {
	_, tx, _, _ := passwordChangeRetirementFixture(t)
	for _, ctx := range []context.Context{nil, context.Background()} {
		if err := CheckUserAnonymizeTOTPUnattachedEnrollmentOutputStorage(ctx, tx); !errors.As(err, new(identity.InvalidInputError)) || tx.calls != 0 {
			t.Fatal("unbounded readiness reached storage", err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := CheckUserAnonymizeTOTPUnattachedEnrollmentOutputStorage(ctx, nil); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("missing borrowed transaction acquired readiness", err)
	}
}

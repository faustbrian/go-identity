package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePasswordResetRequestOutputProgressRejectsUnboundedOrZeroWork(t *testing.T) {
	var work UserAnonymizePasswordResetRequestOutputProgressWork
	if got, err := work.Current(); err == nil || got != (UserAnonymizePasswordResetRequestOutputProgress{}) {
		t.Fatal("zero work disclosed progress", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if got, err := work.Advance(ctx, "", "", true); err == nil || got != (UserAnonymizePasswordResetRequestOutputProgress{}) {
		t.Fatal("zero work accepted exhaustion", err)
	}
	for _, call := range []context.Context{nil, context.WithoutCancel(t.Context()), ctx} {
		got, err := LockUserAnonymizePasswordResetRequestOutputProgress(call, nil, UserAnonymizeCascadeScope{}, UserAnonymizePasswordResetRequestOutputSelection{})
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
			t.Fatal("unbounded or absent transaction reached progress storage", err)
		}
		if _, err := got.Current(); err == nil {
			t.Fatal("invalid admission returned usable progress work")
		}
	}
	cancel()
	if _, err := LockUserAnonymizePasswordResetRequestOutputProgress(ctx, nil, UserAnonymizeCascadeScope{}, UserAnonymizePasswordResetRequestOutputSelection{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation did not stop progress admission", err)
	}
}

func TestUserAnonymizePasswordResetRequestOutputProgressUsesNativeTextOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	first := identity.CommandID("-wAAAAAAAAAAAAAAAAAAAA")
	last := identity.CommandID("AQAAAAAAAAAAAAAAAAAAAA")
	updated := time.Now().UTC().Truncate(time.Microsecond)
	for _, test := range []struct {
		name                              string
		after, expected, next             identity.CommandID
		exhausted, held, alreadyExhausted bool
		want                              bool
	}{
		{name: "C text successor differs from binary", after: first, expected: first, next: last, want: true},
		{name: "decoded binary successor regresses text", after: last, expected: last, next: first},
		{name: "stale predecessor", after: first, next: last},
		{name: "unchanged nonfinal", after: first, expected: first, next: first},
		{name: "empty explicit exhaustion", exhausted: true, want: true},
		{name: "same final cursor", after: first, expected: first, next: first, exhausted: true, want: true},
		{name: "malformed successor", next: "not-a-command"},
		{name: "noncanonical successor", next: "AQAAAAAAAAAAAAAAAAAAAB"},
		{name: "zero successor", next: "AAAAAAAAAAAAAAAAAAAAAA"},
		{name: "held", after: first, expected: first, next: last, held: true},
		{name: "exhausted", after: first, expected: first, next: last, alreadyExhausted: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx := &passwordResetRequestProgressTx{updated: updated}
			current := UserAnonymizePasswordResetRequestOutputProgress{After: test.after, Held: test.held, Exhausted: test.alreadyExhausted}
			work := UserAnonymizePasswordResetRequestOutputProgressWork{state: &passwordResetRequestOutputProgressWork{ctx: ctx, tx: tx, after: string(test.after), current: current}}
			got, err := work.Advance(ctx, test.expected, test.next, test.exhausted)
			if !test.want {
				if err == nil || got != (UserAnonymizePasswordResetRequestOutputProgress{}) || tx.calls != 0 || work.state.current != current {
					t.Fatal("rejected predecessor changed scheduling or reached storage", err)
				}
				return
			}
			want := UserAnonymizePasswordResetRequestOutputProgress{After: test.next, Exhausted: test.exhausted, UpdatedAt: updated}
			if err != nil || got != want || tx.calls != 1 || tx.expected != string(test.expected) || tx.next != string(test.next) {
				t.Fatal("native text predecessor did not advance exact provisional state", err)
			}
			if _, err := work.Advance(ctx, test.next, test.next, true); err == nil || tx.calls != 1 {
				t.Fatal("one borrowed Work advanced twice", err)
			}
		})
	}
}

func TestUserAnonymizePasswordResetRequestOutputProgressCASFailureRetainsObservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	first := identity.CommandID("AQAAAAAAAAAAAAAAAAAAAA")
	for _, failure := range []error{pgx.ErrNoRows, errors.New("storage failed")} {
		tx := &passwordResetRequestProgressTx{err: failure}
		work := UserAnonymizePasswordResetRequestOutputProgressWork{state: &passwordResetRequestOutputProgressWork{ctx: ctx, tx: tx}}
		if got, err := work.Advance(ctx, "", first, false); err == nil || got != (UserAnonymizePasswordResetRequestOutputProgress{}) || work.state.advanced || work.state.current != (UserAnonymizePasswordResetRequestOutputProgress{}) {
			t.Fatal("failed CAS manufactured provisional progress", err)
		}
	}
	for _, value := range []any{UserAnonymizePasswordResetRequestOutputProgress{After: first}, UserAnonymizePasswordResetRequestOutputProgressWork{}} {
		if got := fmt.Sprintf("%+v", value); got != "postgres.UserAnonymizePasswordResetRequestOutputProgress(redacted)" && got != "postgres.UserAnonymizePasswordResetRequestOutputProgressWork(redacted)" {
			t.Fatal("progress diagnostic exposed a cursor")
		}
	}
}

// The driver is the intentional boundary: real predecessor validation and
// provisional state run here; PostgreSQL CAS/guard behavior has integration tests.
type passwordResetRequestProgressTx struct {
	pgx.Tx
	updated        time.Time
	err            error
	calls          int
	expected, next string
}

func (t *passwordResetRequestProgressTx) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	t.calls++
	t.expected, t.next = args[3].(string), args[4].(string)
	return passwordResetRequestProgressRow{updated: t.updated, err: t.err}
}

type passwordResetRequestProgressRow struct {
	updated time.Time
	err     error
}

func (r passwordResetRequestProgressRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	*dest[0].(*time.Time) = r.updated
	return nil
}

func TestUserAnonymizePasswordResetRequestOutputProgressMigrationRejectsInvalidAllocation(t *testing.T) {
	for _, source := range []UserAnonymizePasswordResetRequestOutputProgressMigrationSource{
		{}, {Version: 1}, {Version: 2, ValidationVersion: 2},
		{Version: migrations.Version(math.MaxInt64), ValidationVersion: migrations.Version(math.MaxUint64)},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("an invalid migration allocation supplied executable history")
		}
	}
	source := UserAnonymizePasswordResetRequestOutputProgressMigrationSource{Version: 15, ValidationVersion: 16}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context supplied executable history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration loading supplied executable history", err)
	}
}

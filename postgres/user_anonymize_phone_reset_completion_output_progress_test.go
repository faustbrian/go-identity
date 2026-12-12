package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePhoneResetCompletionOutputProgressRejectsUnownedAdvancement(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	command := func(first byte) identity.CommandID {
		raw := make([]byte, 16)
		raw[0], raw[15] = first, 1
		return identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
	}
	first, last := command(0x68), command(0xd0)
	if first <= last {
		t.Fatal("fixture must distinguish decoded binary and encoded text order")
	}
	for _, candidate := range []struct {
		name                      string
		expected, next            identity.CommandID
		held, exhausted, advanced bool
	}{
		{name: "stale predecessor", expected: first, next: last},
		{name: "binary regression", expected: last, next: first},
		{name: "unchanged nonfinal page", expected: last, next: last},
		{name: "held work", expected: last, next: last, held: true},
		{name: "exhausted work", expected: last, next: last, exhausted: true},
		{name: "already advanced work", expected: last, next: last, advanced: true},
		{name: "malformed predecessor", expected: "malformed", next: last},
		{name: "malformed successor", expected: last, next: "malformed"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			after, err := passwordChangeOutputProgressCursor(last)
			if err != nil {
				t.Fatal(err)
			}
			current := UserAnonymizePhoneResetCompletionOutputProgress{After: last, Held: candidate.held, Exhausted: candidate.exhausted}
			work := UserAnonymizePhoneResetCompletionOutputProgressWork{state: &phoneResetCompletionOutputProgressWork{
				ctx: ctx, current: current, after: bytes.Clone(after), advanced: candidate.advanced,
			}}
			if got, err := work.Advance(ctx, candidate.expected, candidate.next, candidate.held || candidate.exhausted || candidate.advanced); err == nil || got != (UserAnonymizePhoneResetCompletionOutputProgress{}) {
				t.Fatal("unowned page obtained progress or reached storage", err)
			}
			if got, err := work.Current(); err != nil || got != current || !bytes.Equal(work.state.after, after) {
				t.Fatal("rejected advancement changed locked progress", err)
			}
		})
	}
	work := UserAnonymizePhoneResetCompletionOutputProgressWork{state: &phoneResetCompletionOutputProgressWork{ctx: ctx}}
	cancel()
	fresh, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if got, err := work.Current(); !errors.Is(err, context.Canceled) || got != (UserAnonymizePhoneResetCompletionOutputProgress{}) {
		t.Fatal("expired work disclosed progress", err)
	}
	if got, err := work.Advance(fresh, "", "", true); !errors.Is(err, context.Canceled) || got != (UserAnonymizePhoneResetCompletionOutputProgress{}) {
		t.Fatal("a replacement context renewed expired work", err)
	}
}

func TestUserAnonymizePhoneResetCompletionOutputProgressRedactsCustody(t *testing.T) {
	progress := UserAnonymizePhoneResetCompletionOutputProgress{After: "sensitive", Exhausted: true, UpdatedAt: time.Now()}
	if fmt.Sprintf("%+v", progress) != "postgres.UserAnonymizePhoneResetCompletionOutputProgress(redacted)" {
		t.Fatal("phone progress diagnostics exposed original custody or timing")
	}
	if fmt.Sprintf("%+v", UserAnonymizePhoneResetCompletionOutputProgressWork{}) != "postgres.UserAnonymizePhoneResetCompletionOutputProgressWork(redacted)" {
		t.Fatal("phone progress work diagnostics exposed transaction state")
	}
}

func TestUserAnonymizePhoneResetCompletionOutputProgressRejectsUnboundedOrZeroWork(t *testing.T) {
	var work UserAnonymizePhoneResetCompletionOutputProgressWork
	if got, err := work.Current(); err == nil || got != (UserAnonymizePhoneResetCompletionOutputProgress{}) {
		t.Fatal("zero work disclosed progress", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if got, err := work.Advance(ctx, "", "", true); err == nil || got != (UserAnonymizePhoneResetCompletionOutputProgress{}) {
		t.Fatal("zero work accepted exhaustion", err)
	}
	for _, call := range []context.Context{nil, context.WithoutCancel(t.Context()), ctx} {
		got, err := LockUserAnonymizePhoneResetCompletionOutputProgress(call, nil, UserAnonymizeCascadeScope{}, UserAnonymizePasswordResetCompletionOutputSelection{})
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
			t.Fatal("unbounded or absent transaction reached progress storage", err)
		}
		if _, err := got.Current(); err == nil {
			t.Fatal("invalid admission returned usable progress work")
		}
	}
	cancel()
	if _, err := LockUserAnonymizePhoneResetCompletionOutputProgress(ctx, nil, UserAnonymizeCascadeScope{}, UserAnonymizePasswordResetCompletionOutputSelection{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation did not stop progress admission", err)
	}
}

func TestUserAnonymizePhoneResetCompletionOutputProgressMigrationRejectsInvalidAllocation(t *testing.T) {
	for _, source := range []UserAnonymizePhoneResetCompletionOutputProgressMigrationSource{
		{}, {Version: 1}, {Version: 2, ValidationVersion: 2},
		{Version: migrations.Version(math.MaxInt64), ValidationVersion: migrations.Version(math.MaxUint64)},
	} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("an invalid migration allocation supplied executable history")
		}
	}
	source := UserAnonymizePhoneResetCompletionOutputProgressMigrationSource{Version: 15, ValidationVersion: 16}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context supplied executable history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration loading supplied executable history", err)
	}
}

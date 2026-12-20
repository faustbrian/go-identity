package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestReadDeletionConsumerCompletionRejectsInvalidInvocation(t *testing.T) {
	scope := borrowedDeletionPreferenceCompletionScope()
	for _, kind := range []string{
		"nil-contributor", "unconfigured-contributor", "missing-pool", "zero-duration", "short-duration", "long-duration",
		"nil-transaction", "typed-nil-transaction", "nil-context", "missing-tenant", "missing-user", "malformed-cascade", "missing-generation",
	} {
		t.Run(kind, func(t *testing.T) {
			owner := &DeletionPreferenceContributor{pool: &database.Pool{}, maximumDuration: time.Second}
			call, malformed := t.Context(), scope
			var tx pgx.Tx = &borrowedDeletionPreferenceCompletionTestTx{}
			switch kind {
			case "nil-contributor":
				owner = nil
			case "unconfigured-contributor":
				owner = &DeletionPreferenceContributor{}
			case "missing-pool":
				owner.pool = nil
			case "zero-duration":
				owner.maximumDuration = 0
			case "short-duration":
				owner.maximumDuration = time.Millisecond - time.Nanosecond
			case "long-duration":
				owner.maximumDuration = 5*time.Second + time.Nanosecond
			case "nil-transaction":
				tx = nil
			case "typed-nil-transaction":
				tx = (*borrowedDeletionPreferenceCompletionTestTx)(nil)
			case "nil-context":
				call = nil
			case "missing-tenant":
				malformed.TenantID = ""
			case "missing-user":
				malformed.UserID = ""
			case "malformed-cascade":
				malformed.CascadeID = "malformed"
			case "missing-generation":
				malformed.Generation = 0
			}
			ack, err := owner.ReadDeletionConsumerCompletion(call, tx, malformed)
			if _, ok := errors.AsType[i18n.PreferenceInputError](err); !ok || ack.Valid() {
				t.Fatal("invalid borrowed input must return only the native redacted input error", err)
			}
		})
	}
}

func TestReadDeletionConsumerCompletionPreservesAbsenceAndFailure(t *testing.T) {
	owner := &DeletionPreferenceContributor{pool: &database.Pool{}, maximumDuration: time.Second}
	for _, test := range []struct {
		name string
		err  error
	}{
		{name: "absent", err: pgx.ErrNoRows},
		{name: "unavailable", err: errors.New("private storage diagnostic")},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx := &borrowedDeletionPreferenceCompletionTestTx{scan: func(context.Context) error { return test.err }}
			ack, err := owner.ReadDeletionConsumerCompletion(t.Context(), tx, borrowedDeletionPreferenceCompletionScope())
			if ack.Valid() {
				t.Fatal("missing or unreadable evidence returned completion")
			}
			if test.name == "absent" {
				if !errors.Is(err, ErrPreferenceDeletionCheckpointAbsent) {
					t.Fatal("absence must retain its exact native sentinel", err)
				}
			} else if _, ok := errors.AsType[i18n.PreferenceUnavailableError](err); !ok {
				t.Fatal("storage failure must remain redacted and distinct from absence", err)
			}
		})
	}
}

func TestReadDeletionConsumerCompletionBoundsBorrowedRead(t *testing.T) {
	for _, kind := range []string{"configured-budget", "earlier-caller-deadline"} {
		t.Run(kind, func(t *testing.T) {
			owner := &DeletionPreferenceContributor{pool: &database.Pool{}, maximumDuration: time.Second}
			call := t.Context()
			started := time.Now()
			maximum := started.Add(owner.maximumDuration)
			if kind == "earlier-caller-deadline" {
				var cancel context.CancelFunc
				call, cancel = context.WithDeadline(call, started.Add(100*time.Millisecond))
				defer cancel()
				maximum, _ = call.Deadline()
			}
			tx := &borrowedDeletionPreferenceCompletionTestTx{scan: func(read context.Context) error {
				deadline, bounded := read.Deadline()
				if !bounded || deadline.After(maximum.Add(100*time.Millisecond)) || !deadline.After(started) {
					t.Fatal("borrowed read lost its configured or earlier caller deadline")
				}
				if kind == "earlier-caller-deadline" && !deadline.Equal(maximum) {
					t.Fatal("borrowed read extended or replaced the earlier caller deadline")
				}
				return pgx.ErrNoRows
			}}
			if ack, err := owner.ReadDeletionConsumerCompletion(call, tx, borrowedDeletionPreferenceCompletionScope()); !errors.Is(err, ErrPreferenceDeletionCheckpointAbsent) || ack.Valid() {
				t.Fatal("bounded borrowed absence changed its native result", err)
			}
		})
	}
}

func TestReadDeletionConsumerCompletionPreservesCancellation(t *testing.T) {
	owner := &DeletionPreferenceContributor{pool: &database.Pool{}, maximumDuration: time.Second}
	for _, kind := range []string{"cancelled-before-read", "expired-before-read", "cancelled-during-read", "budget-exhausted"} {
		t.Run(kind, func(t *testing.T) {
			contributor := *owner
			call, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := context.Canceled
			tx := &borrowedDeletionPreferenceCompletionTestTx{}
			switch kind {
			case "cancelled-before-read":
				cancel()
			case "expired-before-read":
				var expire context.CancelFunc
				call, expire = context.WithDeadline(call, time.Now().Add(-time.Second))
				defer expire()
				want = context.DeadlineExceeded
			case "cancelled-during-read":
				tx.scan = func(context.Context) error {
					cancel()
					return pgx.ErrNoRows
				}
			case "budget-exhausted":
				contributor.maximumDuration = time.Millisecond
				want = context.DeadlineExceeded
				tx.scan = func(read context.Context) error {
					<-read.Done()
					return pgx.ErrNoRows
				}
			}
			ack, err := contributor.ReadDeletionConsumerCompletion(call, tx, borrowedDeletionPreferenceCompletionScope())
			if !errors.Is(err, want) || errors.Is(err, ErrPreferenceDeletionCheckpointAbsent) || ack.Valid() {
				t.Fatal("cancellation or deadline became absent or usable completion", err)
			}
		})
	}
}

func borrowedDeletionPreferenceCompletionScope() kernel.DeletionCascadeScope {
	return kernel.DeletionCascadeScope{TenantID: "completion-owner", UserID: "original-user", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}
}

// Unimplemented transaction methods panic: the reader may neither query for an
// invalid invocation nor begin, commit, or roll back the owner's transaction.
type borrowedDeletionPreferenceCompletionTestTx struct {
	pgx.Tx
	scan func(context.Context) error
}

func (tx *borrowedDeletionPreferenceCompletionTestTx) QueryRow(ctx context.Context, _ string, _ ...any) pgx.Row {
	if tx.scan == nil {
		panic("unexpected borrowed preference query")
	}
	return borrowedDeletionPreferenceCompletionTestRow{ctx: ctx, scan: tx.scan}
}

type borrowedDeletionPreferenceCompletionTestRow struct {
	ctx  context.Context
	scan func(context.Context) error
}

func (row borrowedDeletionPreferenceCompletionTestRow) Scan(...any) error { return row.scan(row.ctx) }

package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePasswordChangeInputObservation(t *testing.T) {
	for _, retained := range []bool{false, true} {
		tx := passwordChangeInputObservationFixture()
		if !retained {
			tx.err = pgx.ErrNoRows
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, signupMaterialScope(), signupMaterialSelection())
		cancel()
		want := UserAnonymizePasswordChangeInputObservationClear
		if retained {
			want = UserAnonymizePasswordChangeInputObservationRemaining
		}
		if err != nil || got != want || tx.reads != 1 || tx.readiness != 5 {
			t.Fatal("live subject input was not independently observed", retained, got, err)
		}
	}
}

func TestUserAnonymizePasswordChangeInputObservationHoldPrecedesStorage(t *testing.T) {
	tx := passwordChangeInputObservationFixture()
	tx.held = true
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, signupMaterialScope(), signupMaterialSelection())
	if err != nil || got != UserAnonymizePasswordChangeInputObservationHeld || tx.readiness != 0 || tx.reads != 0 {
		t.Fatal("hold did not prevent material inspection", got, err)
	}
}

func TestUserAnonymizePasswordChangeInputObservationMissingHistoryCannotClear(t *testing.T) {
	for missing := 1; missing <= 5; missing++ {
		tx := passwordChangeInputObservationFixture()
		tx.missing = missing
		tx.err = pgx.ErrNoRows
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, signupMaterialScope(), signupMaterialSelection())
		cancel()
		if _, ok := errors.AsType[identity.UnavailableError](err); !ok || got != 0 || tx.reads != 0 {
			t.Fatal("missing selected history became empty inventory", missing, got, err)
		}
	}
}

func TestUserAnonymizePasswordChangeInputObservationRejectsIncompleteCustody(t *testing.T) {
	for field := range 5 {
		tx := passwordChangeInputObservationFixture()
		tx.row[field] = false
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, signupMaterialScope(), signupMaterialSelection())
		cancel()
		if _, ok := errors.AsType[identity.UnavailableError](err); !ok || got != 0 {
			t.Fatal("malformed or foreign candidate became clearance", field, got, err)
		}
	}
}

func TestUserAnonymizePasswordChangeInputObservationRequiresBoundedExactAdmission(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		tx := passwordChangeInputObservationFixture()
		if got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, signupMaterialScope(), signupMaterialSelection()); got != 0 || err == nil || tx.calls != 0 {
			t.Fatal("unbounded observation reached storage", got, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, change := range []func(*UserAnonymizeCascadeScope, *UserAnonymizeConsumerSelection){
		func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.Generation++ },
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.ID = "identity/session" },
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.Contract.Version++ },
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.Contract.Fingerprint[0]++ },
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.RetentionPolicyVersion++ },
	} {
		tx := passwordChangeInputObservationFixture()
		scope, selection := signupMaterialScope(), signupMaterialSelection()
		change(&scope, &selection)
		if got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, scope, selection); got != 0 || err == nil || tx.readiness != 0 {
			t.Fatal("foreign admission reached input history", got, err)
		}
	}
}

func TestUserAnonymizePasswordChangeInputObservationCancellationAndRedaction(t *testing.T) {
	tx := passwordChangeInputObservationFixture()
	tx.err = errors.New("private storage diagnostic")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, signupMaterialScope(), signupMaterialSelection())
	cancel()
	if _, ok := errors.AsType[identity.UnavailableError](err); !ok || got != 0 || err.Error() == tx.err.Error() {
		t.Fatal("storage failure was exposed or became clearance", got, err)
	}
	ctx, cancel = context.WithTimeout(t.Context(), time.Second)
	tx = passwordChangeInputObservationFixture()
	tx.after = cancel
	if got, err := ObserveUserAnonymizePasswordChangeInput(ctx, tx, signupMaterialScope(), signupMaterialSelection()); got != 0 || err == nil {
		t.Fatal("cancelled final read produced clearance", got, err)
	}
}

type passwordChangeInputObservationTx struct {
	*signupMaterialObservationTx
	reads int
	row   []any
	err   error
	after func()
}

func passwordChangeInputObservationFixture() *passwordChangeInputObservationTx {
	return &passwordChangeInputObservationTx{
		signupMaterialObservationTx: signupMaterialObservationFixture(),
		row:                         []any{true, true, true, true, true},
	}
}

func (tx *passwordChangeInputObservationTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if query != userAnonymizePasswordChangeInputObservationSQL {
		return tx.signupMaterialObservationTx.QueryRow(ctx, query, args...)
	}
	tx.reads++
	scope := signupMaterialScope()
	if !reflect.DeepEqual(args, []any{string(scope.TenantID), string(scope.UserID), passwordChangeInputPreparationIdentity[:]}) {
		return signupMaterialObservationRow{err: errors.New("foreign original subject")}
	}
	return signupMaterialObservationRow{values: tx.row, err: tx.err, after: tx.after}
}

package postgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizePhoneResetRequestHistoricalInputRetirement(t *testing.T) {
	c, tx, owner, original := historicalPhoneRetirementFixture(t)
	owner.matched = true
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := c.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
	if err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged || !tx.claim || !tx.erased || !tx.released || tx.rolledBack || owner.calls != 1 || !owner.authenticated {
		t.Fatal("matched original was not atomically staged through claim-first scope", got, err)
	}
	if !bytes.Equal(tx.input, make([]byte, len(tx.input))) {
		t.Fatal("borrowed ciphertext survived staging")
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputRetirementHoldAndOtherRollBack(t *testing.T) {
	for _, held := range []bool{false, true} {
		c, tx, owner, original := historicalPhoneRetirementFixture(t)
		tx.held = held
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := c.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
		cancel()
		want := UserAnonymizePhoneResetRequestHistoricalInputRetirementOther
		if held {
			want = UserAnonymizePhoneResetRequestHistoricalInputRetirementHeld
		}
		if err != nil || got != want || tx.claim || tx.erased || tx.released || !tx.rolledBack {
			t.Fatal("nonmatching or held original left retirement state", got, err)
		}
		if held && (tx.reads != 0 || tx.storage != 0 || owner.calls != 0) {
			t.Fatal("held retirement inspected input or codec")
		}
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputRetirementRetryHasNoCiphertext(t *testing.T) {
	c, tx, owner, original := historicalPhoneRetirementFixture(t)
	tx.existing = true
	tx.claim = true
	tx.erased = true
	tx.row[6] = []byte(nil)
	tx.row[7] = false
	tx.row[8] = tx.marker
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := c.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
	if err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged || owner.calls != 0 || !tx.released || tx.rolledBack {
		t.Fatal("exact disposed retry required ciphertext or changed custody", got, err)
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputRetirementRejectsConflictingState(t *testing.T) {
	for _, mode := range []string{"live-claim", "foreign-marker", "missing-map", "undisposed-retry", "codec-error", "codec-panic", "erase-conflict", "admission-conflict"} {
		c, tx, owner, original := historicalPhoneRetirementFixture(t)
		owner.matched = true
		switch mode {
		case "live-claim":
			tx.existing = true
			tx.retired = false
		case "foreign-marker":
			tx.existing = true
			tx.claimMarker = bytes.Repeat([]byte{9}, 16)
		case "missing-map":
			tx.readErr = pgx.ErrNoRows
		case "undisposed-retry":
			tx.existing = true
		case "codec-error":
			owner.mode = "error"
		case "codec-panic":
			owner.mode = "panic"
		case "erase-conflict":
			tx.eraseRows = 0
		case "admission-conflict":
			tx.signupMaterialObservationTx.missing = 0
			tx.admissionMismatch = true
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := c.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
		cancel()
		if got != 0 || err == nil || tx.released || !tx.rolledBack || strings.Contains(err.Error(), "private") {
			t.Fatal("conflicting state produced a retirement or disclosed diagnostics", mode, got, err)
		}
		if !tx.existing && (tx.claim || tx.erased) {
			t.Fatal("failed staging retained new retirement state", mode)
		}
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputRetirementRequiresBoundedScope(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		c, tx, owner, original := historicalPhoneRetirementFixture(t)
		if got, err := c.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner); got != 0 || err == nil || tx.begun {
			t.Fatal("unbounded staging reached transaction")
		}
	}
}

type historicalPhoneRetirementTx struct {
	*historicalPhoneObservationTx
	marker, claimMarker                                                              []byte
	existing, retired, claim, erased, begun, released, rolledBack, admissionMismatch bool
	readErr                                                                          error
	eraseRows                                                                        int64
}

func historicalPhoneRetirementFixture(t *testing.T) (*Coordinator, *historicalPhoneRetirementTx, *historicalPhoneObservationOwner, identity.CommandID) {
	c, base, owner, original := historicalPhoneObservationFixture(t)
	marker := bytes.Repeat([]byte{1}, 16)
	tx := &historicalPhoneRetirementTx{historicalPhoneObservationTx: base, marker: marker, claimMarker: marker, retired: true, eraseRows: 1}
	tx.row = append(tx.row, true, []byte(nil))
	return c, tx, owner, original
}

func (tx *historicalPhoneRetirementTx) Begin(context.Context) (pgx.Tx, error) {
	tx.begun = true
	return tx, nil
}
func (tx *historicalPhoneRetirementTx) Commit(context.Context) error { tx.released = true; return nil }
func (tx *historicalPhoneRetirementTx) Rollback(context.Context) error {
	tx.rolledBack = true
	if !tx.existing {
		tx.claim = false
		tx.erased = false
	}
	return nil
}
func (tx *historicalPhoneRetirementTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	switch query {
	case historicalPhoneRetirementAdmissionKeySQL:
		return signupMaterialObservationRow{values: []any{tx.marker}}
	case lockHistoricalPhoneRetirementClaimSQL:
		return signupMaterialObservationRow{values: []any{tx.retired, tx.claimMarker}}
	case lockHistoricalPhoneRetirementMappingSQL:
		tx.reads++
		return signupMaterialObservationRow{values: tx.row, err: tx.readErr}
	case lockUserAnonymizeConsumerSQL:
		if tx.admissionMismatch {
			return signupMaterialObservationRow{err: pgx.ErrNoRows}
		}
	}
	return tx.historicalPhoneObservationTx.QueryRow(ctx, query, args...)
}
func (tx *historicalPhoneRetirementTx) Exec(_ context.Context, query string, _ ...any) (pgconn.CommandTag, error) {
	switch query {
	case insertHistoricalPhoneRetirementClaimSQL:
		if tx.signupMaterialObservationTx.calls != 0 || tx.reads != 0 {
			return pgconn.CommandTag{}, errors.New("claim arbitration followed root or mapping locks")
		}
		if tx.existing {
			return pgconn.NewCommandTag("INSERT 0 0"), nil
		}
		tx.claim = true
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case eraseHistoricalPhoneRetirementInputSQL:
		if tx.eraseRows == 1 {
			tx.erased = true
			return pgconn.NewCommandTag("UPDATE 1"), nil
		}
		return pgconn.NewCommandTag("UPDATE 0"), nil
	}
	return pgconn.CommandTag{}, errors.New("unexpected retirement effect")
}

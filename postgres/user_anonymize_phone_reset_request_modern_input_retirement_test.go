package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizePhoneResetRequestModernInputRetirement(t *testing.T) {
	c, base, owner, original := historicalPhoneRetirementFixture(t)
	owner.matched = true
	tx := &modernPhoneRetirementTx{historicalPhoneRetirementTx: base}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := c.StageUserAnonymizePhoneResetRequestModernInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
	if err != nil || got != UserAnonymizePhoneResetRequestModernInputRetirementStaged || !tx.claim || !tx.erased || !tx.released || tx.rolledBack || owner.calls != 1 || !owner.authenticated {
		t.Fatal("modern exact original was not authenticated and atomically retired", got, err)
	}
	if !tx.subjectBound {
		t.Fatal("modern mapping/erasure did not bind the exact admitted subject")
	}
}

func TestUserAnonymizePhoneResetRequestModernInputRetirementHoldAndOther(t *testing.T) {
	for _, held := range []bool{false, true} {
		c, base, owner, original := historicalPhoneRetirementFixture(t)
		base.held = held
		tx := &modernPhoneRetirementTx{historicalPhoneRetirementTx: base}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := c.StageUserAnonymizePhoneResetRequestModernInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
		cancel()
		want := UserAnonymizePhoneResetRequestModernInputRetirementOther
		if held {
			want = UserAnonymizePhoneResetRequestModernInputRetirementHeld
		}
		if err != nil || got != want || tx.claim || tx.erased || tx.released || !tx.rolledBack {
			t.Fatal("held or other input retained speculative custody", got, err)
		}
		if held && (tx.reads != 0 || tx.storage != 0 || owner.calls != 0 || tx.modernStorage != 0) {
			t.Fatal("hold did not precede all storage/codec inspection")
		}
	}
}

func TestUserAnonymizePhoneResetRequestModernInputRetirementExactRetry(t *testing.T) {
	c, base, owner, original := historicalPhoneRetirementFixture(t)
	base.existing, base.claim, base.erased = true, true, true
	base.row[6], base.row[7], base.row[8] = []byte(nil), false, base.marker
	tx := &modernPhoneRetirementTx{historicalPhoneRetirementTx: base}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := c.StageUserAnonymizePhoneResetRequestModernInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
	if err != nil || got != UserAnonymizePhoneResetRequestModernInputRetirementStaged || owner.calls != 0 || !tx.released || tx.rolledBack {
		t.Fatal("identical retirement retry reopened erased input", got, err)
	}
}

func TestUserAnonymizePhoneResetRequestModernInputRetirementRefusesConflicts(t *testing.T) {
	for _, mode := range []string{"live", "foreign", "mapping", "codec", "readiness", "erase", "retry"} {
		c, base, owner, original := historicalPhoneRetirementFixture(t)
		owner.matched = true
		tx := &modernPhoneRetirementTx{historicalPhoneRetirementTx: base}
		switch mode {
		case "live":
			base.existing, base.retired = true, false
		case "foreign":
			base.existing, base.claimMarker = true, []byte("foreign-owner-16")
		case "mapping":
			base.readErr = pgx.ErrNoRows
		case "codec":
			owner.mode = "error"
		case "readiness":
			tx.notReady = true
		case "erase":
			base.eraseRows = 0
		case "retry":
			base.existing = true
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := c.StageUserAnonymizePhoneResetRequestModernInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
		cancel()
		if got != 0 || err == nil || tx.released || !tx.rolledBack {
			t.Fatal("conflict escaped rollback", mode, got, err)
		}
		if !tx.existing && (tx.claim || tx.erased) {
			t.Fatal("failure retained speculative effects", mode)
		}
	}
}

func TestUserAnonymizePhoneResetRequestModernInputRetirementRequiresBoundedScope(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		c, base, owner, original := historicalPhoneRetirementFixture(t)
		tx := &modernPhoneRetirementTx{historicalPhoneRetirementTx: base}
		if got, err := c.StageUserAnonymizePhoneResetRequestModernInputRetirement(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner); got != 0 || err == nil || tx.begun {
			t.Fatal("unbounded modern staging reached storage")
		}
	}
	if strings.Contains(fmt.Sprintf("%v", UserAnonymizePhoneResetRequestModernInputRetirementStaged), "Staged") {
		t.Fatal("disposition escaped redaction")
	}
}

type modernPhoneRetirementTx struct {
	*historicalPhoneRetirementTx
	subjectBound, notReady bool
	modernStorage          int
}

func (tx *modernPhoneRetirementTx) Begin(context.Context) (pgx.Tx, error) {
	tx.begun = true
	return tx, nil
}
func (tx *modernPhoneRetirementTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	switch query {
	case modernPhoneRetirementStorageSQL:
		tx.modernStorage++
		return signupMaterialObservationRow{values: []any{!tx.notReady}}
	case lockModernPhoneRetirementMappingSQL:
		tx.subjectBound = len(args) == 5 && args[4] == string(signupMaterialScope().UserID)
		return tx.historicalPhoneRetirementTx.QueryRow(ctx, lockHistoricalPhoneRetirementMappingSQL, args[:4]...)
	}
	return tx.historicalPhoneRetirementTx.QueryRow(ctx, query, args...)
}
func (tx *modernPhoneRetirementTx) Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	if query == eraseModernPhoneRetirementInputSQL {
		tx.subjectBound = tx.subjectBound && len(args) == 4 && args[3] == string(signupMaterialScope().UserID)
		return tx.historicalPhoneRetirementTx.Exec(ctx, eraseHistoricalPhoneRetirementInputSQL, args[:3]...)
	}
	return tx.historicalPhoneRetirementTx.Exec(ctx, query, args...)
}

func TestUserAnonymizePhoneResetRequestModernInputRetirementMigrationHistory(t *testing.T) {
	prior, err := (UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource{Base: historicalPhoneRetirementHistory(t), Version: 40, ValidationVersion: 41}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := UserAnonymizePhoneResetRequestModernInputRetirementMigrationSource{Base: historicalPhoneRetirementHistorySource(prior), Version: 42}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(prior)+1 || !slices.Equal(history[:len(prior)], prior) {
		t.Fatal("modern history replaced native predecessor bytes", err)
	}
	if step := history[len(prior)]; step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("modern extension allowed destructive or nontransactional install")
	}
	for i, m := range prior {
		changed := slices.Clone(prior)
		changed[i], err = migrations.NewMigration(m.Version(), m.Name(), m.TransactionMode(), m.UpSQL()+"\nSELECT 1;", "")
		if err != nil {
			t.Fatal(err)
		}
		source.Base = historicalPhoneRetirementHistorySource(changed)
		if got, err := source.Load(t.Context()); err == nil || got != nil {
			t.Fatal("counterfeit native history accepted", i)
		}
		source.Base = historicalPhoneRetirementHistorySource(append(slices.Clone(prior[:i]), prior[i+1:]...))
		if got, err := source.Load(t.Context()); err == nil || got != nil {
			t.Fatal("missing native history accepted", i)
		}
	}
	for _, invalid := range []UserAnonymizePhoneResetRequestModernInputRetirementMigrationSource{{}, {Base: historicalPhoneRetirementHistorySource(prior), Version: 41}} {
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid extension allocated a migration")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled extension produced history", err)
	}
}

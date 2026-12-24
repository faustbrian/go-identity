//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// The historical-input readers keep their exact behaviour before the
// suppression expansion, accept the expanded catalog after it, never read a
// marked suppressed mapping as legacy input, and use the suppression-aware
// range index only while it is valid.
func TestHistoricalPhoneInputSuppressionStorageStates(t *testing.T) {
	owner := &historicalPhoneSelectionOwner{entries: make(map[identity.CommandID]historicalPhoneSelectionEntry)}
	var originals []identity.CommandID
	f := historicalPhoneRetirementNativeDatabaseWithPrepare(t, func(f historicalPhoneRetirementNativeFixture) {
		owner.subject = f.scope.UserID
		owner.entries[f.original] = historicalPhoneSelectionEntry{binding: f.owner.expected, input: []byte("opaque original native phone input")}
		originals = append(originals, f.original)
		c := phonePreparationCoordinator(t, f.pool, false, owner)
		for i := range 3 {
			scope := RequestKeyScope{TenantID: f.scope.TenantID, ActorID: "suppression-initiator", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
			key, err := identity.NewIdempotencyKey([]byte(fmt.Sprintf("suppression-storage-original-%d", i)))
			if err != nil {
				t.Fatal(err)
			}
			intent, err := identity.NewRequestIntent(nil)
			if err != nil {
				t.Fatal(err)
			}
			binding, input, err := c.ResolvePreparedRequestKey(f.ctx, scope, key, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner)
			clear(input)
			if err != nil {
				t.Fatal("retain genuine native preparation before cutoff", err)
			}
			originals = append(originals, binding.Admission.CommandID)
		}
		// Every original belongs to the observed subject, so each state's page
		// lists exactly the originals it treats as legacy input.
		for id, entry := range owner.entries {
			entry.matches = true
			owner.entries[id] = entry
		}
		slices.SortFunc(originals, func(a, b identity.CommandID) int {
			return bytes.Compare(historicalPhoneSelectionKey(t, a), historicalPhoneSelectionKey(t, b))
		})
	})
	installHistoricalPhoneSelectionIndex(t, f)
	c := phonePreparationCoordinator(t, f.pool, false, owner)
	var zero UserAnonymizePhoneResetRequestHistoricalInputCursor
	page := func(name string) []identity.CommandID {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInputs(f.ctx, tx, f.scope, f.selection, zero, 16, owner)
		if err != nil || got.Held || got.More {
			t.Fatal(name, "historical selection failed", err)
		}
		return got.Originals
	}
	storage := func(name string) historicalPhoneInputStorage {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		if err := requireHistoricalPhoneInputCutoff(f.ctx, tx); err != nil {
			t.Fatal(name, "installed cutoff not recognised", err)
		}
		s, err := readHistoricalPhoneInputStorage(f.ctx, tx)
		if err != nil {
			t.Fatal(name, err)
		}
		return s
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(sql, err)
		}
	}

	// Before the expansion: no marker, original cutoff and index, every
	// original listed.
	if s := storage("original"); s != (historicalPhoneInputStorage{}) {
		t.Fatal("original catalog read as expanded", s)
	}
	if got := page("original"); !slices.Equal(got, originals) {
		t.Fatal("original catalog changed historical selection", len(got))
	}

	// The expanded catalog: marker column and suppression-aware cutoff body.
	// A marked mapping is never legacy input; unmarked ones still are.
	exec(`ALTER TABLE identity.request_key_mappings ADD COLUMN ` + phoneResetRequestSuppressedColumn + ` boolean`)
	exec(`CREATE OR REPLACE FUNCTION identity.guard_phone_reset_request_preparation_provenance_cutoff() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$` + phoneResetRequestSuppressedCutoffBody + `$$`)
	marked := originals[1]
	// Mappings are immutable, and only a future native suppressed writer sets
	// the marker at insert; the fixture marks one in place with row triggers
	// suspended for this transaction alone.
	mark, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mark.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	if _, err := mark.Exec(f.ctx, `UPDATE identity.request_key_mappings SET `+phoneResetRequestSuppressedColumn+`=true WHERE command_id=$1`, historicalPhoneSelectionKey(t, marked)); err != nil {
		t.Fatal(err)
	}
	// A false-valued marker is not suppressed: every reader keeps it as legacy
	// input, with and without the v2 index.
	if _, err := mark.Exec(f.ctx, `UPDATE identity.request_key_mappings SET `+phoneResetRequestSuppressedColumn+`=false WHERE command_id=$1`, historicalPhoneSelectionKey(t, originals[2])); err != nil {
		t.Fatal(err)
	}
	if err := mark.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	unmarked := slices.DeleteFunc(slices.Clone(originals), func(id identity.CommandID) bool { return id == marked })
	if s := storage("marker"); s != (historicalPhoneInputStorage{marker: true}) {
		t.Fatal("marker catalog misread", s)
	}
	if got := page("marker"); !slices.Equal(got, unmarked) {
		t.Fatal("marker catalog read a suppressed mapping as legacy input", len(got))
	}
	single := func(name string, original identity.CommandID) UserAnonymizePhoneResetRequestHistoricalInputObservation {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInput(f.ctx, tx, f.scope, f.selection, original, owner)
		if _, gone := errors.AsType[identity.ConflictError](err); err != nil && !gone {
			t.Fatal(name, err)
		}
		return got
	}
	if got := single("marked", marked); got != 0 {
		t.Fatal("single observation read a suppressed mapping as legacy input", got)
	}
	if got := single("unmarked", unmarked[0]); got != UserAnonymizePhoneResetRequestHistoricalInputMatch {
		t.Fatal("single observation lost an unmarked legacy input", got)
	}

	// The suppression-aware range index, once valid, is preferred and its
	// deparsed predicate matches the reader's exact expectation.
	exec(historicalPhoneResetInputSuppressedIndexSQL)
	if s := storage("v2"); s != (historicalPhoneInputStorage{marker: true, index: true}) {
		t.Fatal("valid v2 index not preferred", s)
	}
	if got := page("v2"); !slices.Equal(got, unmarked) {
		t.Fatal("v2 index selection read a suppressed mapping or lost legacy input", len(got))
	}
	traced := 0
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInputs(f.ctx, suppressionPageTracingTx{Tx: tx, reads: &traced}, f.scope, f.selection, zero, 16, owner); err != nil || traced != 1 {
		t.Fatal("v2 state did not page through the suppression-aware query", err, traced)
	}
	_ = rollbackPreparation(tx)

	// An invalid v2 index is never used: readers fall back to the original
	// index with the residual marker filter.
	exec(`UPDATE pg_catalog.pg_index SET indisvalid=false WHERE indexrelid='identity.` + historicalPhoneResetInputSuppressedIndexName + `'::regclass`)
	if s := storage("invalid-v2"); s != (historicalPhoneInputStorage{marker: true}) {
		t.Fatal("invalid v2 index was preferred", s)
	}
	if got := page("invalid-v2"); !slices.Equal(got, unmarked) {
		t.Fatal("invalid v2 fallback read a suppressed mapping or lost legacy input", len(got))
	}
}

type suppressionPageTracingTx struct {
	pgx.Tx
	reads *int
}

func (tx suppressionPageTracingTx) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	if query == historicalPhoneResetInputSuppressedPageSQL {
		*tx.reads++
	}
	return tx.Tx.Query(ctx, query, args...)
}

// The H2 migration slice owns this statement; the readers are proven against
// it here before it ships.
var historicalPhoneResetInputSuppressedIndexSQL = `CREATE INDEX CONCURRENTLY ` + historicalPhoneResetInputSuppressedIndexName + `
 ON identity.request_key_mappings(namespace,tenant_id,command_id)
 WHERE ` + historicalPhoneResetInputSuppressedSelectionPredicate + `;`

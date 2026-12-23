//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUnstartedPreparationReleaseIsOwnAttemptOnly(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	for _, schema := range []string{preparationSchemaSQL, admissionPreparationSchemaSQL, counterPreparationSchemaSQL} {
		if _, err := pool.Raw().Exec(ctx, schema); err != nil {
			t.Fatal("install preparation profile", err)
		}
	}
	keys := claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}}
	newRequest := func() claimRequest {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return claimRequest{commandID: id, tenant: "tenant-a", purpose: "identity.otp.send", canonical: []byte{0xa0}, safeFields: []byte{0xa0}}
	}
	reserveProfile := func(q claimRequest, owner [16]byte, profile int16) preparationReservation {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		d, err := lockCommandClaim(ctx, tx, q, keys)
		if err != nil || d == claimConflict {
			t.Fatal("original claim not acquired", err)
		}
		r, err := reservePreparationJournal(ctx, tx, q, d, owner, time.Minute, profile)
		if err != nil {
			t.Fatal("gated reservation rejected", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return r
	}
	reserve := func(q claimRequest, owner [16]byte) preparationReservation {
		t.Helper()
		return reserveProfile(q, owner, 2)
	}
	release := func(q claimRequest, r preparationReservation, owner [16]byte) error {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		if err := releaseUnstartedPreparation(ctx, tx, q, r.journal, owner); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	expire := func(q claimRequest) {
		t.Helper()
		id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	journal := func(q claimRequest) (state string, generation, attempt string, result bool) {
		t.Helper()
		id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
		if err := pool.Raw().QueryRow(ctx, `SELECT state,generation::text,attempt::text,result IS NOT NULL OR terminal_class IS NOT NULL FROM identity.commands WHERE command_id=$1`, id).Scan(&state, &generation, &attempt, &result); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Run("released-key-is-admitted-again-immediately", func(t *testing.T) {
		q := newRequest()
		first := reserve(q, [16]byte{1})
		if !first.generate || first.journal.disposition != journalOwned {
			t.Fatal("first attempt does not own an unstarted generation")
		}
		if busy := reserve(q, [16]byte{2}); busy.journal.disposition != journalBusy {
			t.Fatal("live lease was not busy")
		}
		if err := release(q, first, [16]byte{1}); err != nil {
			t.Fatal("own unstarted lease not released", err)
		}
		if state, _, _, result := journal(q); state != "pending" || result {
			t.Fatal("release wrote a result or terminal state")
		}
		second := reserve(q, [16]byte{2})
		if second.journal.disposition != journalOwned || !second.generate || second.journal.generation != first.journal.generation+1 {
			t.Fatal("released key was not admitted again immediately")
		}
		if err := release(q, first, [16]byte{1}); err == nil {
			t.Fatal("stale attempt released the next attempt's lease")
		}
		if second2 := reserve(q, [16]byte{3}); second2.journal.disposition != journalBusy {
			t.Fatal("second attempt's lease was released by the first")
		}
	})
	t.Run("retained-declaration-profile-is-admitted-again", func(t *testing.T) {
		// The selected magic-link CAPTCHA request retains its declaration
		// (profile 4) before admission; release keeps that declaration.
		q := newRequest()
		q.purpose = "identity.magic-link.request"
		first := reserveProfile(q, [16]byte{12}, 4)
		id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET preparation_declaration='\xa0'::bytea WHERE command_id=$1 AND preparation_declaration IS NULL`, id); err != nil {
			t.Fatal(err)
		}
		if err := release(q, first, [16]byte{12}); err != nil {
			t.Fatal("retained-declaration lease not released", err)
		}
		second := reserveProfile(q, [16]byte{13}, 4)
		if second.journal.disposition != journalOwned || !second.generate {
			t.Fatal("released retained-declaration key was not admitted again")
		}
		var declaration []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT preparation_declaration FROM identity.commands WHERE command_id=$1`, id).Scan(&declaration); err != nil || string(declaration) != "\xa0" {
			t.Fatal("release changed the retained declaration", err)
		}
	})
	t.Run("foreign-owner-refused", func(t *testing.T) {
		q := newRequest()
		first := reserve(q, [16]byte{4})
		if err := release(q, first, [16]byte{5}); err == nil {
			t.Fatal("another holder released this lease")
		}
		var conflict identity.ConflictError
		if err := release(q, first, [16]byte{5}); !errors.As(err, &conflict) {
			t.Fatal("foreign release was not a conflict", err)
		}
	})
	t.Run("started-preparation-refused", func(t *testing.T) {
		q := newRequest()
		first := reserve(q, [16]byte{6})
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := startJournalPreparation(ctx, tx, q, first.journal, [16]byte{6}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := release(q, first, [16]byte{6}); err == nil {
			t.Fatal("started preparation lease was released")
		}
		expire(q)
		if after := reserve(q, [16]byte{7}); after.generate {
			t.Fatal("started preparation became regenerable")
		}
	})
	t.Run("retained-ciphertext-refused", func(t *testing.T) {
		// The schema admits ciphertext only after a start marker; the release
		// refuses the retained output row in its own right too.
		q := newRequest()
		first := reserve(q, [16]byte{9})
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := startJournalPreparation(ctx, tx, q, first.journal, [16]byte{9}); err != nil {
			t.Fatal(err)
		}
		if err := retainJournalPreparation(ctx, tx, q, first.journal, [16]byte{9}, []byte("synthetic-authenticated-ciphertext")); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := release(q, first, [16]byte{9}); err == nil {
			t.Fatal("lease with retained ciphertext was released")
		}
		if state, _, _, result := journal(q); state != "pending" || result {
			t.Fatal("refused release changed the journal")
		}
	})
	t.Run("frozen-plan-refused", func(t *testing.T) {
		q := newRequest()
		first := reserve(q, [16]byte{10})
		id, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET command_plan='\xa0'::bytea WHERE command_id=$1`, id); err != nil {
			t.Fatal("freeze a plan on the unstarted row", err)
		}
		if err := release(q, first, [16]byte{10}); err == nil {
			t.Fatal("lease with a frozen command plan was released")
		}
		var live bool
		if err := pool.Raw().QueryRow(ctx, `SELECT lease_until>clock_timestamp() FROM identity.commands WHERE command_id=$1`, id).Scan(&live); err != nil || !live {
			t.Fatal("refused release ended the live lease", err)
		}
	})
	t.Run("expired-lease-refused", func(t *testing.T) {
		q := newRequest()
		first := reserve(q, [16]byte{8})
		expire(q)
		if err := release(q, first, [16]byte{8}); err == nil {
			t.Fatal("expired lease released again")
		}
	})
}

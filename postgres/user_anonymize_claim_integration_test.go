//go:build integration

package postgres

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeClaimRetainsOriginalProofAcrossKeyRotation(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	installUnlinkPreparationHistory(t, ctx, pool, MigrationSource{})
	spec := anonymizationProofIntent()
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	keys := claimKeys{current: 1, retained: map[uint32][32]byte{1: {7}, 2: {8}}}
	rotated := claimKeys{current: 2, retained: keys.retained}
	proof := [32]byte{31}
	owner := [16]byte{1}
	var reservation journalReservation
	execute := func(request claimRequest, k claimKeys, want claimDisposition) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		got, err := lockCommandClaim(ctx, tx, request, k)
		if err != nil || got != want {
			t.Fatalf("claim disposition %v, want %v: %v", got, want, err)
		}
		if got == claimNew {
			reservation, err = reserveJournal(ctx, tx, request, got, owner, time.Minute)
			if err != nil || reservation.disposition != journalOwned || reservation.generation != 1 {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	prepare := func(cmd identity.Command, custody [32]byte, k claimKeys) claimRequest {
		t.Helper()
		q, err := prepareUserAnonymizeClaim(cmd, custody, k.retained[k.current])
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	first := prepare(command, proof, keys)
	execute(first, keys, claimNew)
	same := prepare(command, proof, rotated)
	other := prepare(command, [32]byte{32}, rotated)
	execute(same, rotated, claimReplay)
	execute(other, rotated, claimConflict)
	open := func(q claimRequest) (journalWorkFence, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		return beginJournal(ctx, tx, q, rotated, reservation, owner)
	}
	if fence, err := open(same); err != nil || fence.generation != reservation.generation {
		t.Fatal("original proof did not open its leased Work after rotation", err)
	}
	if fence, err := open(other); !errors.As(err, new(identity.ConflictError)) || fence.generation != 0 {
		t.Fatal("substituted proof opened the original leased Work", err)
	}
	plain, err := prepareClaim(command, rotated.retained[rotated.current])
	if err != nil {
		t.Fatal(err)
	}
	execute(plain, rotated, claimConflict)
	changed := spec
	changed.ExpectedLegalHoldVersion++
	changedCommand, err := identity.NewUserAnonymizeCommand(changed)
	if err != nil {
		t.Fatal(err)
	}
	execute(prepare(changedCommand, proof, rotated), rotated, claimConflict)
	id, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	var hash, storedSafe []byte
	var retained uint32
	if err := pool.Raw().QueryRow(ctx, `SELECT fingerprint, safe_fields, fingerprint_key_version
 FROM identity.identity_command_id_claims WHERE command_id=$1`, id).Scan(&hash, &storedSafe, &retained); err != nil {
		t.Fatal(err)
	}
	want := claimFingerprint(keys.retained[keys.current], first.canonical)
	if retained != keys.current || !bytes.Equal(hash, want[:]) || !bytes.Equal(storedSafe, plain.safeFields) {
		t.Fatal("replay changed the original stored-key fingerprint or leaked custody to safe scope")
	}
}

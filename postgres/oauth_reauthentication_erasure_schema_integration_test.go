//go:build integration

package postgres

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestOAuthReauthenticationErasurePreservesInstalledGuard(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	prefix := AccountUnlinkPreparationValidationMigrationSource{
		Base: AccountUnlinkPreparationMigrationSource{Base: unlinkPreparationInstalledPrefix(), Version: 20}, Version: 21,
	}
	installUnlinkPreparationHistory(t, ctx, pool, prefix)
	read := func() string {
		t.Helper()
		var body string
		if err := pool.Raw().QueryRow(ctx, `SELECT pg_catalog.pg_get_functiondef('identity.guard_command_preparation()'::pg_catalog.regprocedure)`).Scan(&body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	before := read()
	installUnlinkPreparationHistory(t, ctx, pool, OAuthReauthenticationPreparationErasureMigrationSource{Base: prefix, Version: 22})
	after := read()
	change := "\n  OR (OLD.purpose IN('identity.oauth.reauthentication-start','identity.oauth.reauthenticate') AND coalesce(OLD.preparation_profile IN(3,4),false))"
	if strings.Count(after, change) != 1 || strings.Replace(after, change, "", 1) != before {
		t.Fatal("reauthentication must extend only the selected RP classifier of the actual installed guard")
	}
}

func TestOAuthReauthenticationPreparedJournalErasesAfterDefinitiveReceipt(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	prefix := AccountUnlinkPreparationValidationMigrationSource{Base: AccountUnlinkPreparationMigrationSource{Base: unlinkPreparationInstalledPrefix(), Version: 20}, Version: 21}
	installUnlinkPreparationHistory(t, ctx, pool, OAuthReauthenticationPreparationErasureMigrationSource{Base: prefix, Version: 22})
	keys := claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}}
	owner := [16]byte{1}
	for _, op := range []identity.FeatureOperation{OAuthRPReauthenticationStartOperation(), identity.OAuthReauthenticationOperation()} {
		for _, profile := range []int16{3, 4} {
			t.Run(fmt.Sprintf("%s/profile-%d", op.OperationID, profile), func(t *testing.T) {
				b := codecBinding()
				var err error
				b.CommandID, err = identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
				b.ActorID, b.RecordID, b.CorrelationID = identity.ActorID(b.UserID), string(b.CommandID), string(b.CommandID)
				q := claimRequest{commandID: b.CommandID, tenant: b.TenantID, purpose: b.OperationID, feature: &op,
					canonical: []byte{0xa0}, safeFields: commandSafeFields(b, &op)}
				raw, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				disposition, err := lockCommandClaim(ctx, tx, q, keys)
				if err != nil || disposition != claimNew {
					t.Fatal("original claim", disposition, err)
				}
				r, err := reservePreparationJournal(ctx, tx, q, disposition, owner, time.Minute, profile)
				if err != nil || !r.generate {
					t.Fatal("original generation reservation", err)
				}
				if _, err := tx.Exec(ctx, `UPDATE identity.commands SET preparation_declaration='\xa0'::bytea WHERE command_id=$1`, raw); err != nil {
					t.Fatal(err)
				}
				if err := startJournalPreparation(ctx, tx, q, r.journal, owner); err != nil {
					t.Fatal(err)
				}
				if err := retainJournalPreparation(ctx, tx, q, r.journal, owner, []byte("synthetic-preparation-checkpoint")); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL WHERE command_id=$1`, raw); err == nil {
					t.Fatal("pending original allowed output erasure before its receipt")
				}
				term, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer term.Rollback(ctx)
				result := featureOutcome(b, &op, identity.CommitOutcomeNotCommitted, 0)
				if err := terminalizeJournal(ctx, term, q, r.journal, owner, result, "denied"); err != nil {
					t.Fatal("the definitive original could not finish", err)
				}
				if err := term.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				var erased bool
				const observe = `SELECT state='aborted' AND result IS NOT NULL AND preparation_declaration IS NOT NULL
 AND preparation_started_generation=1 AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 FROM identity.commands WHERE command_id=$1`
				if err := pool.Raw().QueryRow(ctx, observe, raw).Scan(&erased); err != nil || !erased {
					t.Fatal("definitive receipt left recoverable output or lost original metadata", err)
				}
				replay, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer replay.Rollback(ctx)
				disposition, err = lockCommandClaim(ctx, replay, q, keys)
				if err != nil || disposition != claimReplay {
					t.Fatal("the terminal original claim was not replayable", disposition, err)
				}
				stored, err := reservePreparationJournal(ctx, replay, q, disposition, [16]byte{2}, time.Minute, profile)
				if err != nil || stored.generate || stored.journal.disposition != journalTerminal || stored.journal.result == nil || stored.journal.result.Outcome != result.Outcome || stored.journal.result.Binding != b {
					t.Fatal("terminal replay changed the original or regenerated output", err)
				}
			})
		}
	}
}

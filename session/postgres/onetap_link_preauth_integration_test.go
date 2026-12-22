//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// A link flow is stored and read with its subject, and only its own user's
// link callback can reserve and consume it.
func TestOneTapLinkPreAuthStoresAndConsumesOnlyForItsUser(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	for _, source := range []migrations.Source{PreAuthMigrationSource{Schema: c.Schema, Version: 25}, PreAuthIssueMigrationSource{Schema: c.Schema, Version: 26}, OneTapStartPreAuthMigrationSource{Schema: c.Schema, Version: 27, ValidationVersion: 28}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	start, link, provider, use := oneTapLinkPreAuthFixture(t)
	raw := mustCommandBytes(t, start.CommandID)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,$5)`, raw, string(start.TenantID), start.OperationID, make([]byte, 32), []byte{0xa0}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, string(start.TenantID), start.OperationID); err != nil {
		t.Fatal(err)
	}
	field, err := OneTapLinkStartPreAuthField(link)
	if err != nil {
		t.Fatal(err)
	}
	command := func(t *testing.T, b identity.CommandBinding, fields ...identity.FeatureField) identity.Command {
		t.Helper()
		cmd, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: kernel.OneTapLinkStartOperation(), Fields: fields})
		if err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	stage := func(t *testing.T, b identity.CommandBinding, cmd identity.Command) error {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := stageOneTapLinkStartPreAuth(ctx, preAuthTestTx{tx}, b, cmd, c, link, provider); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	// Another signed-in user cannot stage a flow committed to member-a.
	foreign := start
	foreign.UserID, foreign.ActorID = "member-b", "member-b"
	if err := stage(t, foreign, command(t, foreign, field)); err == nil {
		t.Fatal("member-b staged member-a's link flow")
	}
	changed := field
	changed.Value.Bytes = append([]byte(nil), field.Value.Bytes...)
	changed.Value.Bytes[0] ^= 0xff
	if err := stage(t, start, command(t, start, changed)); err == nil {
		t.Fatal("a changed flow commitment staged the link")
	}
	if err := stage(t, start, command(t, start)); err == nil {
		t.Fatal("a command without the flow commitment staged the link")
	}
	if err := stage(t, start, command(t, start, field)); err != nil {
		t.Fatal("stage the signed-in link flow", err)
	}
	// Recovery reads the staged start's evidence for its own command only.
	recovered := func(t *testing.T, b identity.CommandBinding) kernel.RecoveryStatus {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		status, err := readPreAuthIssueEvidence(ctx, preAuthTestTx{tx}, c, b)
		if err != nil {
			t.Fatal("read link start evidence", err)
		}
		return status
	}
	if status := recovered(t, start); status != kernel.RecoveryCommitted {
		t.Fatal("the staged link start did not recover as committed", status)
	}
	unstaged := start
	if unstaged.CommandID, err = identity.NewCommandID(); err != nil {
		t.Fatal(err)
	}
	unstaged.CorrelationID = string(unstaged.CommandID)
	if status := recovered(t, unstaged); status != kernel.RecoveryNotCommitted {
		t.Fatal("another link start command recovered the staged flow", status)
	}
	// The same command under a changed binding contradicts the stored
	// evidence: it is unknown, never committed or not committed.
	member := start
	member.UserID, member.ActorID = "member-b", "member-b"
	anonymousSchema := start
	anonymousSchema.SchemaID = kernel.OneTapStartOperation().SchemaID
	for name, changed := range map[string]identity.CommandBinding{"member-b": member, "anonymous schema": anonymousSchema} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		status, err := readPreAuthIssueEvidence(ctx, preAuthTestTx{tx}, c, changed)
		_ = tx.Rollback(ctx)
		if status != kernel.RecoveryUnknown || !errors.Is(err, session.ErrUnavailable) {
			t.Fatal("a changed binding recovered the staged link evidence", name, status, err)
		}
	}
	bound, _ := link.ProviderBindings()
	loaded, err := ReadProviderPreAuth(ctx, pool.Raw(), c, start.TenantID, bound.Transaction.Binding.ID, provider)
	again, _ := loaded.ProviderBindings()
	if err != nil || again.Transaction.Binding.Intent.InitiatingSubject != bound.Transaction.Binding.Intent.InitiatingSubject {
		t.Fatal("restart read lost the link flow's subject", err)
	}
	attempt := func(t *testing.T, candidate PreAuthUse, anonymous bool) error {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if anonymous {
			return ReserveAssertionOneTapPreAuth(ctx, preAuthTestTx{tx}, c, link, provider, candidate)
		}
		return ReserveOneTapLinkPreAuth(ctx, preAuthTestTx{tx}, c, link, provider, candidate)
	}
	other := use
	other.Command.UserID, other.Command.ActorID = "member-b", "member-b"
	if err := attempt(t, other, false); err == nil {
		t.Fatal("another user reserved the link flow")
	}
	if err := attempt(t, use, true); err == nil {
		t.Fatal("the anonymous callback path reserved a link flow")
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := ReserveOneTapLinkPreAuth(ctx, preAuthTestTx{tx}, c, link, provider, use); err != nil {
		t.Fatal("the user's own link callback could not reserve its flow", err)
	}
	if err := FinalizeOneTapLinkPreAuth(ctx, preAuthTestTx{tx}, c, link, provider, use); err != nil {
		t.Fatal("the user's own link callback could not consume its flow", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var consumed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT state='consumed' FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(start.TenantID), string(bound.Transaction.Binding.ID)).Scan(&consumed); err != nil || !consumed {
		t.Fatal("link flow was not consumed", err)
	}
	if err := attempt(t, use, false); err == nil {
		t.Fatal("a consumed link flow was reserved again")
	}
}

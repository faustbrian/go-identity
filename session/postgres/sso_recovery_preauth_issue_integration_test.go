//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func testOwnedSSORecoveryPreAuthIssue(t *testing.T, ctx context.Context, pool *database.Pool, base IssueExecutorConfig) {
	t.Helper()
	base.Coordinator.FinalAuthentication = nil
	config := PreAuthIssueExecutorConfig{Repository: base.Repository, Coordinator: base.Coordinator, Authorization: base.Authorization, Clock: base.Clock, ActorID: "sso-recovery-service", Action: session.SSORecoveryPreAuthAction, Origin: "https://identity.test", PolicyID: "sso-recovery", PolicyVersion: 1, AuditRetentionVersion: 1, Purpose: session.PreAuthSSORecovery}
	executor, err := NewSSORecoveryPreAuthIssueExecutor(pool, config)
	if err != nil {
		t.Fatal("compose explicit native SSO recovery initiation", err)
	}
	key, err := session.NewDigestKey(29, bytes.Repeat([]byte{29}, 32))
	if err != nil {
		t.Fatal(err)
	}
	issuerConfig := session.PreAuthIssuerConfig{ActorID: config.ActorID, Action: config.Action, Origin: config.Origin, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, Clock: config.Clock, MaximumDuration: 2 * time.Second, FlowTTL: 5 * time.Minute, LookupKey: key, TokenSize: 32, Purpose: session.PreAuthSSORecovery}
	issuer, err := session.NewSSORecoveryPreAuthIssuer(executor, issuerConfig)
	if err != nil {
		t.Fatal("compose explicit core SSO recovery initiation", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	capability, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	scope := session.SSORecoveryPreAuthScope{OrganizationID: "recovery-organization", RecipientID: "recovery-recipient", PolicyVersion: 7, CapabilityID: string(capability)}
	prepared, err := issuer.PrepareSSORecovery(session.PreAuthPrepareInput{CommandID: id, TenantID: "issue", CorrelationID: "sso-recovery-initiation"}, scope)
	if err != nil {
		t.Fatal("prepare original scoped recovery flow", err)
	}
	command, ok := prepared.Command()
	if !ok {
		t.Fatal("original recovery command unavailable")
	}
	original, err := command.Record.SSORecoveryBindings()
	if err != nil || original.Scope != scope {
		t.Fatal("preparation changed scoped recovery intent", err)
	}
	var sessionsBefore, sessionsAfter int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sessions`).Scan(&sessionsBefore); err != nil {
		t.Fatal(err)
	}
	out, err := issuer.Issue(ctx, prepared)
	if err != nil || out.CommitOutcome != identity.CommitOutcomeCommitted || out.Replayed {
		t.Fatal("native scoped recovery initiation did not commit", err)
	}
	wire, err := out.Token.Reveal()
	if err != nil {
		t.Fatal("new committed recovery withheld original browser credential", err)
	}
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.SSORecoveryPreAuthDigest(key, original.Transaction.Binding, scope)
	if err != nil || digest != original.Transaction.Cookie {
		t.Fatal("recovery cookie lost exact original scope commitment", err)
	}
	loaded, err := ReadSSORecoveryPreAuth(ctx, pool.Raw(), config.Repository, "issue", original.Transaction.Binding.ID)
	if err != nil {
		t.Fatal("read native scoped recovery flow", err)
	}
	actual, err := loaded.SSORecoveryBindings()
	if err != nil || actual != original || loaded.CheckSSORecovery(original.Transaction.Binding.IssuedAt, original.Transaction.Binding, scope, digest) != nil {
		t.Fatal("durable recovery flow changed original scope or possession", err)
	}
	if _, err := ReadPreAuth(ctx, pool.Raw(), config.Repository, "issue", original.Transaction.Binding.ID); err == nil {
		t.Fatal("ordinary flow reader exposed SSO recovery record")
	}
	if _, err := NewPreAuthIssueExecutor(pool, config); err == nil {
		t.Fatal("ordinary executor accepted recovery-only profile")
	}
	if _, err := session.NewPreAuthIssuer(executor, issuerConfig); err == nil {
		t.Fatal("ordinary issuer accepted recovery-only profile")
	}
	if _, err := command.Record.Bindings(); err == nil {
		t.Fatal("recovery record acquired ordinary flow projection")
	}
	legacyConfig := config
	legacyConfig.Action, legacyConfig.Purpose = "identity.otp.signin", session.PreAuthSessionIssuance
	legacyExecutor, err := NewPreAuthIssueExecutor(pool, legacyConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyExecutor.ExecutePreAuthIssuance(ctx, command); err == nil {
		t.Fatal("ordinary executor issued a scoped recovery command")
	}
	changed := original
	changed.Scope.PolicyVersion++
	changedCommand := command
	changedCommand.Record, err = session.NewSSORecoveryPreAuthTransaction(changed)
	if err != nil {
		t.Fatal(err)
	}
	conflicting, err := executor.ExecutePreAuthIssuance(ctx, changedCommand)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || conflicting.Receipt.Outcome != identity.CommitOutcomeConflict {
		t.Fatal("same recovery issuance command retargeted enforcement policy", err)
	}
	repeated, err := executor.ExecutePreAuthIssuance(ctx, command)
	if err != nil || !repeated.Replayed || repeated.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact recovery issuance replay did not retain historical outcome", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	borrowed := preAuthTestTx{tx}
	for _, operation := range []func() error{
		func() error { return InsertPreAuth(ctx, borrowed, config.Repository, command.Record) },
		func() error { return ReservePreAuth(ctx, borrowed, config.Repository, command.Record, PreAuthUse{}) },
		func() error { return FinalizePreAuth(ctx, borrowed, config.Repository, command.Record, PreAuthUse{}) },
	} {
		if err := operation(); err == nil {
			t.Fatal("ordinary pre-auth operation admitted recovery record")
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewSSORecoveryPreAuthIssueExecutor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	restartedIssuer, err := session.NewSSORecoveryPreAuthIssuer(restarted, issuerConfig)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := restartedIssuer.Recover(ctx, command)
	if err != nil || replay.CommitOutcome != identity.CommitOutcomeCommitted || !replay.Replayed || replay.Flow != (session.PreAuthTransaction{}) || !reflect.DeepEqual(replay.Cookie, http.Cookie{}) {
		t.Fatal("recovery replay renewed flow or cookie delivery", err)
	}
	if _, err := replay.Token.Reveal(); !errors.Is(err, session.ErrInvalidToken) {
		t.Fatal("recovery replay disclosed browser credential")
	}
	var flows, evidence, audits, events int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.preauth_transactions WHERE tenant_id='issue' AND flow_id=$1),(SELECT count(*) FROM session_store.preauth_issuances WHERE command_id=$2),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$2),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$2),(SELECT count(*) FROM session_store.sessions)`, string(original.Transaction.Binding.ID), mustCommandBytes(t, id)).Scan(&flows, &evidence, &audits, &events, &sessionsAfter); err != nil || flows != 1 || evidence != 1 || audits != 1 || events != 1 || sessionsAfter != sessionsBefore {
		t.Fatal("SSO recovery initiation lost atomic singleton effects or created a session", err)
	}
}

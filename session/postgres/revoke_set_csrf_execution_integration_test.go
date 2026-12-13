//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// Invoke beside strict cookie logout in the genuine native issuance fixture.
// The parent fixture owns the PostgreSQL service, migrations and strict issuer.
func testOwnedCookieRevokeSet(t *testing.T, ctx context.Context, pool *database.Pool, reader *session.SessionService, config IssueExecutorConfig, key session.CSRFKey, issue func(*testing.T) (session.GetRequest, session.GetResult, session.CSRFToken)) {
	t.Helper()
	config.Coordinator.FinalAuthentication = nil
	makeExecutor := func(t *testing.T, sessions *session.SessionService, keys []session.CSRFKey) *CookieRevokeSetExecutor {
		t.Helper()
		e, err := NewCookieRevokeSetExecutor(pool, RevokeSetExecutorConfig{Execution: config, Sessions: sessions}, keys)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	prepare := func(t *testing.T, caller session.GetResult, token session.CSRFToken, all, include bool, maximum uint32) session.RevokeSetRequest {
		t.Helper()
		spec, _ := caller.Session.Bindings()
		op := session.RevokeOtherOperation()
		if all {
			op = session.RevokeAllOperation()
		}
		b := revokeBinding()
		b.TenantID, b.UserID, b.ActorID, b.RecordID, b.OperationID, b.SchemaID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID), spec.SessionID, op.OperationID, op.SchemaID
		b.CommandID, _ = identity.NewCommandID()
		var command session.SessionCommand
		var err error
		if all {
			command, err = session.NewRevokeAllCommand(b, caller.Session, include, maximum)
		} else {
			command, err = session.NewRevokeOtherCommand(b, caller.Session, maximum)
		}
		if err != nil {
			t.Fatal(err)
		}
		request, err := reader.PrepareRevokeSetWithCSRF(caller, command, token, key)
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	assertEffects := func(t *testing.T, request session.RevokeSetRequest, count int) {
		t.Helper()
		command, _ := request.Command()
		set, _ := command.RevokeSet()
		var transitions, audits, events int
		err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.set_revocations WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.outcome=$2),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, mustCommandBytes(t, set.Binding.CommandID), int64(audit.OutcomeSucceeded)).Scan(&transitions, &audits, &events)
		if err != nil || transitions != count || audits != count || events != count {
			t.Fatal("non-atomic/duplicate set effects", err, transitions, audits, events)
		}
	}
	activeCount := func(t *testing.T, caller session.Session) int {
		t.Helper()
		spec, _ := caller.Bindings()
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2 AND state='active'`, string(spec.TenantID), string(spec.UserID)).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	t.Run("public cookie composition preserves a usable original synchronizer", func(t *testing.T) {
		input, caller, token := issue(t)
		issue(t)
		e := makeExecutor(t, reader, []session.CSRFKey{key})
		base, err := session.NewSetRevocationService(reader, e, session.SetRevocationConfig{PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, MaximumSessions: 100, MaximumDuration: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		strict, err := session.NewCookieSetRevocationService(base, []session.CSRFKey{key})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := identity.NewCommandID()
		first, err := strict.RevokeOther(ctx, session.RevokeOtherInput{TenantID: input.TenantID, Credential: input.Credential, CommandID: id, CorrelationID: "strict-cookie-set"}, token)
		if err != nil || first.CommitOutcome != identity.CommitOutcomeCommitted || first.CurrentSessionRevoked {
			t.Fatal("public cookie revoke-other", err)
		}
		current, err := reader.Get(ctx, input)
		if err != nil || !current.Authenticated {
			t.Fatal("preserved cookie lost admission", err)
		}
		spec, _ := current.Session.Bindings()
		original, _ := caller.Session.Bindings()
		vector, _ := spec.Authority.Bindings()
		if spec.Version != original.Version+1 {
			t.Fatal("preserved cookie did not advance exact source version")
		}
		issue(t)
		id, _ = identity.NewCommandID()
		second, err := strict.RevokeAll(ctx, session.RevokeAllInput{TenantID: input.TenantID, Credential: input.Credential, CommandID: id, CorrelationID: "strict-cookie-set", IncludeCurrent: true, ExpectedSubjectVersion: vector.User.Version}, token)
		if err != nil || second.CommitOutcome != identity.CommitOutcomeCommitted || !second.CurrentSessionRevoked || second.RevokedCount != 2 || second.SessionVersion != spec.Version+1 {
			t.Fatal("preserved cookie/token could not revoke all", err)
		}
		if current, err := reader.Get(ctx, input); err != nil || current.Authenticated {
			t.Fatal("included source still authenticates", err)
		}
	})
	for _, mode := range []string{"other", "all-preserve", "all-include"} {
		t.Run(mode+" exact source disposition and replay", func(t *testing.T) {
			input, caller, token := issue(t)
			_, sibling, _ := issue(t)
			spec, _ := caller.Session.Bindings()
			vector, _ := spec.Authority.Bindings()
			before := activeCount(t, caller.Session)
			include := mode == "all-include"
			request := prepare(t, caller, token, mode != "other", include, 100)
			keys := []session.CSRFKey{key}
			e := makeExecutor(t, reader, keys)
			keys[0] = session.CSRFKey{}
			result, err := e.ExecuteRevokeSetWithCSRF(ctx, request)
			want := before - 1
			if include {
				want = before
			}
			if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted || int(result.RevokedCount) != want || result.SubjectVersion != vector.User.Version || result.CurrentSessionRevoked != include || result.Receipt.Feature.AfterVersion != spec.Version+1 {
				t.Fatal("strict native set commit", err, result.Receipt.Outcome, result.RevokedCount, want)
			}
			replay, err := e.ExecuteRevokeSetWithCSRF(ctx, request)
			if err != nil || replay.Receipt.Binding != result.Receipt.Binding || replay.Receipt.Outcome != result.Receipt.Outcome || replay.Receipt.AuditEventID != result.Receipt.AuditEventID || replay.RevokedCount != result.RevokedCount || replay.CurrentSessionRevoked != include {
				t.Fatal("terminal replay changed set result", err)
			}
			assertEffects(t, request, 1)
			if current, err := reader.Get(ctx, input); err != nil || current.Authenticated == include {
				t.Fatal("wrong source authentication disposition", err)
			}
			native := e.base.owned.native
			siblingSpec, _ := sibling.Session.Bindings()
			if got, err := native.Get(ctx, siblingSpec.TenantID, siblingSpec.SessionID); err != nil || !got.Revoked {
				t.Fatal("owned sibling survived", err)
			}
			stored, err := native.Get(ctx, spec.TenantID, spec.SessionID)
			if err != nil || stored.Revoked != include {
				t.Fatal("wrong source tombstone", err)
			}
			if !include {
				wantSession, err := cookieRevokeSetSuccessor(caller.Session, &revokeCSRFInput{token: token, key: key})
				if err != nil {
					t.Fatal(err)
				}
				a, _, _ := encodeRecord(wantSession)
				z, _, _ := encodeRecord(stored.Session)
				if !bytes.Equal(a, z) {
					t.Fatal("survivor changed original authentication, lifetime or CSRF")
				}
				state, _ := stored.Session.CSRFState().Bindings()
				if err := stored.Session.CSRFState().Check(state.Binding, token, key); err != nil {
					t.Fatal("survivor lost original CSRF possession", err)
				}
			}
			q, access := revokeRecoveryInput(result.Receipt.Binding)
			restarted := makeExecutor(t, reader, []session.CSRFKey{key})
			history, err := restarted.RecoverRevokeSetCommand(ctx, q, access)
			if err != nil || history.Command.Outcome != identity.CommitOutcomeCommitted || history.RevokedCount != result.RevokedCount || history.CurrentSessionRevoked != include || history.SessionVersion != spec.Version+1 {
				t.Fatal("restart lost historical set result", err)
			}
			q.TenantID = "foreign"
			if foreign, err := restarted.RecoverRevokeSetCommand(ctx, q, access); err == nil || foreign.RevokedCount != 0 {
				t.Fatal("foreign recovery disclosed set metadata")
			}
		})
	}
	t.Run("wrong named key foreign reader and legacy dispatch deny before reservation", func(t *testing.T) {
		_, caller, token := issue(t)
		request := prepare(t, caller, token, false, false, 100)
		wrong, _ := session.NewCSRFKey(key.Version(), []byte("different-independent-key-material"))
		foreign := *reader
		for _, e := range []*CookieRevokeSetExecutor{makeExecutor(t, reader, []session.CSRFKey{wrong}), makeExecutor(t, &foreign, []session.CSRFKey{key})} {
			if out, err := e.ExecuteRevokeSetWithCSRF(ctx, request); err == nil || out.Receipt.Outcome != identity.CommitOutcomeInvalid {
				t.Fatal("untrusted strict custody executed", err)
			}
		}
		e := makeExecutor(t, reader, []session.CSRFKey{key})
		if _, err := e.ExecuteRevokeSet(ctx, request); !errors.Is(err, session.ErrCSRFDenied) {
			t.Fatal("strict executor allowed legacy dispatch", err)
		}
		if _, err := e.base.ExecuteRevokeSet(ctx, request); !errors.Is(err, session.ErrCSRFDenied) {
			t.Fatal("legacy executor downgraded cookie custody", err)
		}
		command, _ := request.Command()
		set, _ := command.RevokeSet()
		var claims int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1`, mustCommandBytes(t, set.Binding.CommandID)).Scan(&claims); err != nil || claims != 0 {
			t.Fatal("denial reserved command", err)
		}
		assertEffects(t, request, 0)
	})
	t.Run("original Work rejects missing or substituted ephemeral CSRF", func(t *testing.T) {
		for _, mode := range []string{"missing", "wrong-token"} {
			t.Run(mode, func(t *testing.T) {
				_, caller, token := issue(t)
				issue(t)
				request := prepare(t, caller, token, false, false, 100)
				before := activeCount(t, caller.Session)
				e, err := NewRevokeSetExecutor(pool, RevokeSetExecutorConfig{Execution: config, Sessions: reader})
				if err != nil {
					t.Fatal(err)
				}
				if mode == "wrong-token" {
					wrong, _ := session.NewCSRFToken()
					e.owned.native.cookieRevokeSet = &revokeCSRFInput{token: wrong, key: key}
				}
				b, command, plan, _, err := e.prepareSet(request)
				if err != nil {
					t.Fatal(err)
				}
				reservation, _, err := e.owned.coordinator.ReserveCommand(ctx, b, command, plan)
				if err != nil || reservation == (kernel.Reservation{}) {
					t.Fatal("strict Work reservation", err)
				}
				work, err := e.owned.coordinator.Begin(ctx, reservation)
				if err != nil {
					t.Fatal(err)
				}
				defer e.owned.coordinator.Abort(work, identity.UnavailableError{})
				_, err = e.owned.coordinator.ApplyFeature(ctx, work, command)
				var forbidden identity.ForbiddenError
				if !errors.As(err, &forbidden) {
					t.Fatal("invalid ephemeral CSRF survived original Work", err)
				}
				e.owned.coordinator.Abort(work, err)
				if activeCount(t, caller.Session) != before {
					t.Fatal("CSRF failure partially revoked set")
				}
				assertEffects(t, request, 0)
			})
		}
	})
	t.Run("changed primary original record and whole-set bound abort atomically", func(t *testing.T) {
		for _, mode := range []string{"changed-CSRF", "bound"} {
			t.Run(mode, func(t *testing.T) {
				_, caller, token := issue(t)
				issue(t)
				issue(t)
				maximum := uint32(100)
				if mode == "bound" {
					maximum = 1
				}
				request := prepare(t, caller, token, false, false, maximum)
				if mode == "changed-CSRF" {
					spec, _ := caller.Session.Bindings()
					changed, _, _ := csrfAdmissionFixture(t, caller.Session)
					payload, _, err := encodeRecord(changed)
					if err != nil {
						t.Fatal(err)
					}
					if _, err = pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$1::jsonb WHERE tenant_id=$2 AND session_id=$3`, string(payload), string(spec.TenantID), spec.SessionID); err != nil {
						t.Fatal(err)
					}
				}
				before := activeCount(t, caller.Session)
				e := makeExecutor(t, reader, []session.CSRFKey{key})
				if result, err := e.ExecuteRevokeSetWithCSRF(ctx, request); err == nil || result.Receipt.Outcome == identity.CommitOutcomeCommitted || result.RevokedCount != 0 {
					t.Fatal("stale/bounded set committed", err)
				}
				if activeCount(t, caller.Session) != before {
					t.Fatal("denial partially revoked set")
				}
				assertEffects(t, request, 0)
			})
		}
	})
	t.Run("pending original command cannot duplicate set mutation", func(t *testing.T) {
		_, caller, token := issue(t)
		issue(t)
		request := prepare(t, caller, token, false, false, 100)
		before := activeCount(t, caller.Session)
		e := makeExecutor(t, reader, []session.CSRFKey{key})
		b, command, plan, _, err := e.base.prepareSet(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, receipt, err := e.base.owned.coordinator.ReserveCommand(ctx, b, command, plan); err != nil || receipt.Outcome != identity.CommitOutcomeInProgress {
			t.Fatal("pending original reservation", err)
		}
		out, err := e.ExecuteRevokeSetWithCSRF(ctx, request)
		if err != nil || out.Receipt.Outcome != identity.CommitOutcomeInProgress || out.RevokedCount != 0 || out.SubjectVersion != 0 || out.CurrentSessionRevoked {
			t.Fatal("pending command became apparent success", err, out.Receipt.Outcome)
		}
		q, access := revokeRecoveryInput(b)
		history, err := e.RecoverRevokeSetCommand(ctx, q, access)
		if err != nil || history.Command.Outcome != identity.CommitOutcomeInProgress || history.RevokedCount != 0 || history.CurrentSessionRevoked {
			t.Fatal("pending recovery invented set result", err)
		}
		if activeCount(t, caller.Session) != before {
			t.Fatal("pending replay changed active set")
		}
		assertEffects(t, request, 0)
	})
	t.Run("unknown commit retains original command and recovers without replacement", func(t *testing.T) {
		_, caller, token := issue(t)
		issue(t)
		request := prepare(t, caller, token, false, false, 100)
		before := activeCount(t, caller.Session)
		// Match the existing coordinator's deferred-rejection fixture: failure
		// occurs at Commit, after native/audit/outbox staging, not during Apply.
		// This proves ambiguous noncommit, not a lost successful acknowledgement.
		_, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_cookie_set_commit() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION USING ERRCODE=''23514'',MESSAGE=''test rejection'';END';CREATE CONSTRAINT TRIGGER reject_cookie_set_commit AFTER INSERT ON session_store.set_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.reject_cookie_set_commit()`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_cookie_set_commit ON session_store.set_revocations;DROP FUNCTION public.reject_cookie_set_commit()`); err != nil {
				t.Error("deferred-rejection fixture restoration failed", err)
			}
		}()
		e := makeExecutor(t, reader, []session.CSRFKey{key})
		out, err := e.ExecuteRevokeSetWithCSRF(ctx, request)
		if err == nil || out.Receipt.Outcome != identity.CommitOutcomeUnknown || out.RevokedCount != 0 || out.SubjectVersion != 0 || out.CurrentSessionRevoked {
			t.Fatal("deferred commit rejection fabricated a terminal result", err, out.Receipt.Outcome)
		}
		assertEffects(t, request, 0)
		replay, err := e.ExecuteRevokeSetWithCSRF(ctx, request)
		if err != nil || replay.Receipt.Outcome != identity.CommitOutcomeInProgress || replay.RevokedCount != 0 {
			t.Fatal("unknown replay replaced the original command", err, replay.Receipt.Outcome)
		}
		b := out.Receipt.Binding
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, mustCommandBytes(t, b.CommandID)); err != nil {
			t.Fatal(err)
		}
		q, access := revokeRecoveryInput(b)
		history, err := e.RecoverRevokeSetCommand(ctx, q, access)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || history.Command.Outcome != identity.CommitOutcomeNotCommitted || history.RevokedCount != 0 || history.CurrentSessionRevoked {
			t.Fatal("unknown outcome did not reconcile original primary evidence", err, history.Command.Outcome)
		}
		if activeCount(t, caller.Session) != before {
			t.Fatal("ambiguous noncommit or its replay changed the session set")
		}
		assertEffects(t, request, 0)
	})
}

//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// Invoke from the native issuance fixture beside testOwnedCookieRevoke:
// testOwnedCookieUpdate(t, ctx, pool, reader, ownedConfig, cookie, csrfKey, makeStrict).
// issue must complete genuine NewSessionIssuerWithCSRF prepared issuance and
// return the original cookie admission and original synchronizer, as makeStrict does.
func testOwnedCookieUpdate(t *testing.T, ctx context.Context, pool *database.Pool, reader *session.SessionService, config IssueExecutorConfig, cookie session.CookiePolicy, key session.CSRFKey, issue func(*testing.T) (session.GetRequest, session.GetResult, session.CSRFToken)) {
	t.Helper()
	config.Coordinator.FinalAuthentication = nil
	nextKey, err := session.NewCSRFKey(key.Version()+1, bytes.Repeat([]byte{0x61}, 32))
	if err != nil {
		t.Fatal(err)
	}
	keys := []session.CSRFKey{key, nextKey}
	type cookieUpdater interface {
		Prepare(session.GetResult, session.UpdatePreparation, session.CSRFToken) (session.PreparedCookieUpdate, error)
		Update(context.Context, session.PreparedCookieUpdate) (session.CookieUpdateResult, error)
		Recover(context.Context, session.PreparedCookieUpdate) (session.UpdateResult, error)
	}
	newUpdater := func(t *testing.T, nativeKeys []session.CSRFKey) cookieUpdater {
		t.Helper()
		executor, err := NewCookieUpdateExecutor(pool, UpdateExecutorConfig{Execution: config, Sessions: reader}, nativeKeys)
		if err != nil {
			t.Fatal(err)
		}
		base, err := session.NewSessionUpdater(reader, executor, session.UpdateConfig{PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, MaximumDuration: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		updater, err := session.NewCookieSessionUpdater(base, nextKey, keys)
		if err != nil {
			t.Fatal(err)
		}
		return updater
	}
	updater := newUpdater(t, keys)
	native, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	preparation := func(t *testing.T, caller session.GetResult, label string) session.UpdatePreparation {
		t.Helper()
		spec, err := caller.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return session.UpdatePreparation{CommandID: id, CorrelationID: "m38-cookie-label", SessionID: spec.SessionID, ExpectedVersion: spec.Version, DeviceLabel: label}
	}
	assertLabel := func(t *testing.T, record session.Session, label string) {
		t.Helper()
		spec, _ := record.Bindings()
		query := session.SessionPageQuery{TenantID: spec.TenantID, UserID: spec.UserID, Audience: spec.Audience, Limit: 100}
		for pages := 0; pages < 10; pages++ {
			page, err := native.ReadSessionPage(ctx, query)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range page.Entries {
				stored, _ := entry.Session.Bindings()
				query.AfterSessionID = stored.SessionID
				if stored.SessionID == spec.SessionID {
					if entry.Label != label || stored.Version != spec.Version {
						t.Fatal("owned page lost the committed label or version")
					}
					return
				}
			}
			if !page.HasMore {
				break
			}
		}
		t.Fatal("updated session absent from bounded owned page traversal")
	}
	assertSuccessor := func(t *testing.T, before, after session.Session, proof session.CSRFToken) {
		t.Helper()
		old, _ := before.Bindings()
		next, _ := after.Bindings()
		oldAuthority, _ := old.Authority.Bindings()
		nextAuthority, _ := next.Authority.Bindings()
		wantAuthority := oldAuthority
		wantAuthority.Session.Version++
		if next.Version != old.Version+1 || nextAuthority != wantAuthority {
			t.Fatal("label update changed unrelated authority or skipped its single CAS")
		}
		unchanged := next
		unchanged.Version, unchanged.Authority = old.Version, old.Authority
		if !reflect.DeepEqual(old, unchanged) {
			t.Fatal("label update changed credential, family, authentication, lifetime policy or accepted activity")
		}
		now := time.Now().UTC()
		oldLife, oldErr := before.Lifetime(now)
		nextLife, nextErr := after.Lifetime(now)
		if oldErr != nil || nextErr != nil || !oldLife.ExpiresAt.Equal(nextLife.ExpiresAt) {
			t.Fatal("label update changed original expiry")
		}
		binding := session.CSRFBinding{TenantID: next.TenantID, SessionID: next.SessionID, SessionVersion: next.Version}
		state, err := after.CSRFState().Bindings()
		if err != nil || state.KeyVersion != nextKey.Version() || state.Binding != binding || after.CSRFState().Check(binding, proof, nextKey) != nil {
			t.Fatal("replacement synchronizer was not persisted with the exact successor and issuance key")
		}
	}
	assertReceipt := func(t *testing.T, result session.UpdateResult, input session.UpdatePreparation, caller session.GetResult) {
		t.Helper()
		spec, _ := caller.Session.Bindings()
		want := identity.RecoveryQuery{CommandID: input.CommandID, TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, OperationID: session.UpdateOperation().OperationID, RecordID: spec.SessionID}
		if result.CommandID != input.CommandID || result.CommitOutcome != identity.CommitOutcomeCommitted || result.Recovery != want || result.RetryAfter != 0 {
			t.Fatal("update changed its exact committed command or recovery scope")
		}
	}
	assertEffects := func(t *testing.T, id identity.CommandID, want int) {
		t.Helper()
		var updates, audits, events int
		err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_updates WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.outcome=$2),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, mustCommandBytes(t, id), int64(audit.OutcomeSucceeded)).Scan(&updates, &audits, &events)
		if err != nil || updates != want || audits != want || events != want {
			t.Fatal("protected update effects were not atomic and exactly once", err)
		}
	}
	t.Run("edit and clear retain original cookie and deliver only the committed successor proof", func(t *testing.T) {
		input, caller, originalProof := issue(t)
		editInput := preparation(t, caller, "Work laptop")
		edit, err := updater.Prepare(caller, editInput, originalProof)
		if err != nil {
			t.Fatal(err)
		}
		result, err := updater.Update(ctx, edit)
		if err != nil || result.Device.Label != "Work laptop" || result.Replayed {
			t.Fatal("strict cookie label edit failed", err)
		}
		assertReceipt(t, result.UpdateResult, editInput, caller)
		replacement, err := result.Synchronizer()
		if err != nil {
			t.Fatal("committed edit withheld its original replacement proof", err)
		}
		current, err := reader.Get(ctx, input)
		if err != nil || !current.Authenticated {
			t.Fatal("label edit lost the exact original cookie", err)
		}
		assertSuccessor(t, caller.Session, current.Session, replacement)
		assertLabel(t, current.Session, "Work laptop")
		assertEffects(t, editInput.CommandID, 1)
		clearInput := preparation(t, current, "")
		if _, err = updater.Prepare(current, clearInput, originalProof); !errors.Is(err, session.ErrCSRFDenied) {
			t.Fatal("original proof still admitted a mutation after the label edit", err)
		}
		duplicate, err := updater.Update(ctx, edit)
		if !errors.Is(err, session.ErrInvalidSessionCommand) {
			t.Fatal("the locally consumed preparation ran a second attempt", err)
		}
		if _, err = duplicate.Synchronizer(); err == nil {
			t.Fatal("a duplicate attempt redelivered synchronizer custody")
		}
		observed, err := updater.Recover(ctx, edit)
		if err != nil || !observed.Replayed || observed.Session != (session.Session{}) || observed.Device != (session.Device{}) {
			t.Fatal("recovery returned live session/display metadata", err)
		}
		assertReceipt(t, observed, editInput, caller)
		assertEffects(t, editInput.CommandID, 1)
		clear, err := updater.Prepare(current, clearInput, replacement)
		if err != nil {
			t.Fatal("replacement proof cannot prepare the next mutation", err)
		}
		cleared, err := updater.Update(ctx, clear)
		if err != nil || cleared.Device.Label != "" {
			t.Fatal("strict cookie label clear failed", err)
		}
		assertReceipt(t, cleared.UpdateResult, clearInput, current)
		clearProof, err := cleared.Synchronizer()
		if err != nil {
			t.Fatal("committed clear withheld replacement proof", err)
		}
		afterClear, err := reader.Get(ctx, input)
		if err != nil || !afterClear.Authenticated {
			t.Fatal("label clear lost the exact original cookie", err)
		}
		assertSuccessor(t, current.Session, afterClear.Session, clearProof)
		assertLabel(t, afterClear.Session, "")
		assertEffects(t, clearInput.CommandID, 1)
		revokeExecutor, err := NewCookieRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: config, Sessions: reader}, keys)
		if err != nil {
			t.Fatal(err)
		}
		base, err := session.NewSignOutService(reader, revokeExecutor, session.SignOutConfig{Cookie: cookie, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, MaximumDuration: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		signout, err := session.NewCookieSignOutService(base, keys)
		if err != nil {
			t.Fatal(err)
		}
		request := func() session.SignOutRequest {
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			return session.SignOutRequest{TenantID: input.TenantID, CommandID: id, CorrelationID: "m38-after-clear", Transport: session.CredentialCookie, Credential: input.Credential}
		}
		denied, err := signout.SignOut(ctx, request(), replacement)
		if !errors.Is(err, session.ErrCSRFDenied) || denied.SignedOut || denied.ClearCookie {
			t.Fatal("pre-clear proof authorized signout or cleared the cookie", err)
		}
		out, err := signout.SignOut(ctx, request(), clearProof)
		if err != nil || out.CommitOutcome != identity.CommitOutcomeCommitted || !out.SignedOut || !out.ClearCookie || out.Cookie.Value != "" || out.Cookie.MaxAge != -1 {
			t.Fatal("replacement proof cannot sign out the original cookie", err)
		}
		if got, err := reader.Get(ctx, input); err != nil || got.Authenticated {
			t.Fatal("signed-out original cookie still authenticates", err)
		}
	})
	assertNativeKeyMismatch := func(t *testing.T, nativeKeys []session.CSRFKey) {
		t.Helper()
		input, caller, proof := issue(t)
		mismatched := newUpdater(t, nativeKeys)
		intent := preparation(t, caller, "Not committed")
		prepared, err := mismatched.Prepare(caller, intent, proof)
		if err != nil {
			t.Fatal(err)
		}
		out, err := mismatched.Update(ctx, prepared)
		if !errors.Is(err, session.ErrCSRFDenied) || out.CommitOutcome != identity.CommitOutcomeInvalid || out.Session != (session.Session{}) || out.Device != (session.Device{}) {
			t.Fatal("native key denial claimed commitment or returned metadata", err)
		}
		if _, err = out.Synchronizer(); err == nil {
			t.Fatal("native key denial delivered successor proof")
		}
		var claims int
		if err = pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1`, mustCommandBytes(t, intent.CommandID)).Scan(&claims); err != nil || claims != 0 {
			t.Fatal("native key denial reserved a command", err)
		}
		assertEffects(t, intent.CommandID, 0)
		got, err := reader.Get(ctx, input)
		wantBytes, _, _ := encodeRecord(caller.Session)
		gotBytes, _, _ := encodeRecord(got.Session)
		if err != nil || !got.Authenticated || !bytes.Equal(wantBytes, gotBytes) {
			t.Fatal("native key denial changed the original cookie session", err)
		}
	}
	t.Run("native original and successor key mismatches deny before reservation", func(t *testing.T) {
		wrongOriginal, err := session.NewCSRFKey(key.Version(), bytes.Repeat([]byte{0x62}, 32))
		if err != nil {
			t.Fatal(err)
		}
		wrongSuccessor, err := session.NewCSRFKey(nextKey.Version(), bytes.Repeat([]byte{0x63}, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Run("original", func(t *testing.T) { assertNativeKeyMismatch(t, []session.CSRFKey{wrongOriginal, nextKey}) })
		t.Run("successor", func(t *testing.T) { assertNativeKeyMismatch(t, []session.CSRFKey{key, wrongSuccessor}) })
	})
	t.Run("audit failure rolls label and replacement proof back together", func(t *testing.T) {
		input, caller, proof := issue(t)
		intent := preparation(t, caller, "Must roll back")
		prepared, err := updater.Prepare(caller, intent, proof)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_m38_update_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'test rejection';END$$;CREATE TRIGGER reject_m38_update_audit BEFORE INSERT ON audit.identity_command_bindings FOR EACH ROW EXECUTE FUNCTION public.reject_m38_update_audit()`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_m38_update_audit ON audit.identity_command_bindings;DROP FUNCTION public.reject_m38_update_audit()`); err != nil {
				t.Error("fixture restoration failed", err)
			}
		}()
		out, err := updater.Update(ctx, prepared)
		if err == nil || out.CommitOutcome == identity.CommitOutcomeCommitted || out.Session != (session.Session{}) || out.Device != (session.Device{}) {
			t.Fatal("rolled-back update returned successful metadata", err)
		}
		if _, err = out.Synchronizer(); err == nil {
			t.Fatal("rolled-back update delivered replacement proof")
		}
		got, err := reader.Get(ctx, input)
		wantBytes, _, _ := encodeRecord(caller.Session)
		gotBytes, _, _ := encodeRecord(got.Session)
		if err != nil || !got.Authenticated || !bytes.Equal(wantBytes, gotBytes) {
			t.Fatal("rollback changed the original session or synchronizer", err)
		}
		assertLabel(t, got.Session, "")
		assertEffects(t, intent.CommandID, 0)
	})
	t.Run("keyed retry recovers the first outcome with the current proof only", func(t *testing.T) {
		input, caller, proof := issue(t)
		keysConfig, err := kernel.NewRequestKeyConfig("session-cookie-label-test", [32]byte{0x49}, kernel.CommandQueryPolicy{
			Authorization: config.Authorization, Clock: config.Clock, PolicyVersion: config.PolicyVersion,
		})
		if err != nil {
			t.Fatal(err)
		}
		ownerConfig := CookieLabelCommandConfig{Execution: UpdateExecutorConfig{Execution: config, Sessions: reader},
			RequestKeys: keysConfig, IssueKey: nextKey, RetainedKeys: keys}
		command, err := NewCookieLabelCommand(pool, ownerConfig)
		if err != nil {
			t.Fatal(err)
		}
		intent := preparation(t, caller, "Keyed laptop")
		requestKey, err := identity.NewIdempotencyKey([]byte(string(intent.CommandID)))
		if err != nil {
			t.Fatal(err)
		}
		req := CookieLabelCommandRequest{Source: input, Proof: proof, RequestKey: requestKey,
			SessionID: intent.SessionID, ExpectedVersion: intent.ExpectedVersion, DeviceLabel: intent.DeviceLabel}
		ownerID, _ := caller.Session.Bindings()
		charged := 0
		admit := func(bounded context.Context, user identity.UserID) error {
			if _, ok := bounded.Deadline(); !ok || user != ownerID.UserID {
				t.Fatal("transport admission lost authenticated ownership or the original budget")
			}
			charged++
			return nil
		}
		first, err := command.UpdateCookieLabel(ctx, req, admit)
		freshProof, proofErr := first.Synchronizer()
		if err != nil || proofErr != nil || first.Replayed || first.Device.Label != intent.DeviceLabel || first.CommitOutcome != identity.CommitOutcomeCommitted || charged != 1 {
			t.Fatal("fresh transport-keyed update failed", err, proofErr)
		}
		assertEffects(t, first.CommandID, 1)
		restarted, err := NewCookieLabelCommand(pool, ownerConfig)
		if err != nil {
			t.Fatal(err)
		}
		old, err := restarted.UpdateCookieLabel(ctx, req, admit)
		if !errors.Is(err, session.ErrCSRFDenied) || old.CommandID != "" || charged != 1 {
			t.Fatal("retired proof learned command history or reached the quota callback", err)
		}
		req.Proof = freshProof
		replayed, err := restarted.UpdateCookieLabel(ctx, req, admit)
		_, replayProofErr := replayed.Synchronizer()
		if err != nil || replayProofErr == nil || !replayed.Replayed || replayed.CommandID != first.CommandID ||
			replayed.CommitOutcome != identity.CommitOutcomeCommitted || replayed.Device != (session.Device{}) || replayed.Session != (session.Session{}) || charged != 2 {
			t.Fatal("current proof could not recover the old expected version without replacement custody", err)
		}
		for _, changed := range []CookieLabelCommandRequest{
			{Source: req.Source, Proof: req.Proof, RequestKey: req.RequestKey, SessionID: req.SessionID, ExpectedVersion: req.ExpectedVersion, DeviceLabel: "Different label"},
			{Source: req.Source, Proof: req.Proof, RequestKey: req.RequestKey, SessionID: req.SessionID, ExpectedVersion: req.ExpectedVersion + 1, DeviceLabel: req.DeviceLabel},
		} {
			got, err := restarted.UpdateCookieLabel(ctx, changed, admit)
			var conflict identity.ConflictError
			if !errors.As(err, &conflict) || got.CommandID != "" {
				t.Fatal("changed stable intent acquired original command history", err)
			}
		}
		current, err := reader.Get(ctx, input)
		if err != nil || !current.Authenticated {
			t.Fatal("retry changed original cookie authority", err)
		}
		assertLabel(t, current.Session, intent.DeviceLabel)
		assertSuccessor(t, caller.Session, current.Session, freshProof)
		assertEffects(t, first.CommandID, 1)
	})
}

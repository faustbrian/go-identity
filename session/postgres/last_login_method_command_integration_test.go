//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func testNativeLastLoginMethodPreferences(t *testing.T, ctx context.Context, pool *database.Pool, reader *session.SessionService, execution IssueExecutorConfig, csrfKey session.CSRFKey, issue func(*testing.T) (session.GetRequest, session.GetResult, session.CSRFToken)) {
	t.Helper()
	// The native issuance fixture has already applied and validated the scoped
	// last-method table. Add only the two further optional histories here.
	for _, source := range []migrations.Source{
		LastLoginMethodErasureMigrationSource{Schema: execution.Repository.Schema, Version: 3502},
		LastLoginMethodPreferenceMigrationSource{Schema: execution.Repository.Schema, Version: 3503},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("load optional preference history", err)
			}
		}
	}
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "native-preferences", NoticeVersion: "notice-v1", Methods: []session.LoginMethodID{"password"}, Retention: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewLastLoginMethodPreferenceExecutor(pool, LastLoginMethodPreferenceExecutorConfig{
		Execution: execution, Sessions: reader, Policy: policy, CSRFKeys: []session.CSRFKey{csrfKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	get, original, proof := issue(t)
	user, err := original.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(t *testing.T, kind session.LastLoginMethodPreferenceKind, token session.CSRFToken) (session.LastLoginMethodPreference, identity.CommandBinding, error) {
		t.Helper()
		fresh, err := reader.Get(ctx, get)
		if err != nil {
			t.Fatal(err)
		}
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		op, _ := kind.Operation()
		binding := identity.CommandBinding{TenantID: user.TenantID, UserID: user.UserID, ActorID: identity.ActorID(user.UserID), ActorKind: authorization.SubjectUser,
			CommandID: id, CorrelationID: string(id), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
			PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion}
		request, err := reader.PrepareLastLoginMethodPreference(fresh, binding, kind, policy, token, csrfKey)
		return request, binding, err
	}
	state := func(t *testing.T, wantConsent bool) {
		t.Helper()
		obs, consent, err := executor.native.ReadLastLoginMethod(ctx, user.TenantID, user.UserID, "native-preferences", "notice-v1")
		if err != nil || consent != wantConsent || obs != (session.LastLoginMethodObservation{}) {
			t.Fatal("unexpected consent state or an invented observation", err)
		}
	}
	state(t, false)
	if _, _, err := prepare(t, session.LastLoginMethodOptIn, session.CSRFToken{}); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("missing current synchronizer could prepare consent", err)
	}
	optIn, binding, err := prepare(t, session.LastLoginMethodOptIn, proof)
	if err != nil {
		t.Fatal(err)
	}
	commit := func(t *testing.T, request session.LastLoginMethodPreference) {
		t.Helper()
		result, err := executor.Execute(ctx, request)
		if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("protected native preference did not commit", result.Outcome, err)
		}
	}
	commit(t, optIn)
	state(t, true)
	for _, kind := range []session.LastLoginMethodPreferenceKind{session.LastLoginMethodClear, session.LastLoginMethodWithdraw} {
		request, _, err := prepare(t, kind, proof)
		if err != nil {
			t.Fatal(err)
		}
		commit(t, request)
		state(t, kind == session.LastLoginMethodClear)
	}
	commit(t, optIn) // Exact replay acknowledges original commitment, but must not restore withdrawn consent.
	state(t, false)
	var auditCount, eventCount int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, mustCommandBytes(t, binding.CommandID)).Scan(&auditCount, &eventCount); err != nil || auditCount != 1 || eventCount != 1 {
		t.Fatal("native preference did not retain exactly one original audit and event", err)
	}
	current, err := reader.Get(ctx, get)
	if err != nil || !current.Authenticated || !sameRecordForLoginPreference(t, current.Session, original.Session) {
		t.Fatal("privacy preference changed the original session or protection proof", err)
	}
	t.Run("audit failure rolls consent back", func(t *testing.T) {
		request, command, err := prepare(t, session.LastLoginMethodOptIn, proof)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_preference_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture audit rejection'; END$$;
CREATE TRIGGER reject_preference_audit BEFORE INSERT ON audit.identity_command_bindings FOR EACH ROW EXECUTE FUNCTION public.reject_preference_audit()`); err != nil {
			t.Fatal("install fixture audit failure", err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_preference_audit ON audit.identity_command_bindings; DROP FUNCTION public.reject_preference_audit()`); err != nil {
				t.Error("restore fixture audit writer", err)
			}
		}()
		result, err := executor.Execute(ctx, request)
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("audit failure returned committed consent", err)
		}
		state(t, false)
		var events int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1`, mustCommandBytes(t, command.CommandID)).Scan(&events); err != nil || events != 0 {
			t.Fatal("failed consent left a success event", err)
		}
	})
	t.Run("disabled credential denies prepared consent", func(t *testing.T) {
		request, _, err := prepare(t, session.LastLoginMethodOptIn, proof)
		if err != nil {
			t.Fatal(err)
		}
		const update = `UPDATE identity.credential_references SET enabled=$4 WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3`
		args := []any{string(user.TenantID), string(user.UserID), user.Authentication.CredentialID}
		tag, err := pool.Raw().Exec(ctx, update, append(args, false)...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("disable exact fixture credential", err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, update, append(args, true)...); err != nil {
				t.Error("restore exact fixture credential", err)
			}
		}()
		result, err := executor.Execute(ctx, request)
		var denied identity.ForbiddenError
		if !errors.As(err, &denied) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("disabled original credential still authorized consent", err)
		}
		state(t, false)
	})
	t.Run("lost acknowledgement recovers without restoring withdrawn consent", func(t *testing.T) {
		request, command, err := prepare(t, session.LastLoginMethodOptIn, proof)
		if err != nil {
			t.Fatal(err)
		}
		faultPool, fault := newSessionMutationAckFaultPool(t, ctx, pool, `INSERT INTO `+executor.native.schema+`.last_login_methods AS preference`)
		faulted, err := NewLastLoginMethodPreferenceExecutor(faultPool, LastLoginMethodPreferenceExecutorConfig{
			Execution: execution, Sessions: reader, Policy: policy, CSRFKeys: []session.CSRFKey{csrfKey},
		})
		if err != nil {
			t.Fatal(err)
		}
		result, err := faulted.Execute(ctx, request)
		var unknown identity.UnknownCommitError
		if !fault.hit.Load() || !errors.As(err, &unknown) || result.Outcome != identity.CommitOutcomeUnknown || result.Binding != command {
			t.Fatal("lost acknowledgement falsely resolved the original command", result.Outcome, err)
		}
		state(t, true)
		withdraw, _, err := prepare(t, session.LastLoginMethodWithdraw, proof)
		if err != nil {
			t.Fatal(err)
		}
		commit(t, withdraw)
		query := identity.RecoveryQuery{CommandID: command.CommandID, TenantID: command.TenantID, UserID: command.UserID,
			ActorID: command.ActorID, ActorKind: command.ActorKind, OperationID: command.OperationID}
		known, err := executor.Recover(ctx, query, executor.caller(command))
		if err != nil || known.Outcome != identity.CommitOutcomeCommitted || known.Binding != command {
			t.Fatal("recovery lost the single committed outcome", known.Outcome, err)
		}
		state(t, false)
	})
	t.Run("request key preserves the original exact cookie outcome", func(t *testing.T) {
		keys, err := kernel.NewRequestKeyConfig("last-login-preference-test", [32]byte{0x63}, kernel.CommandQueryPolicy{
			Authorization: execution.Authorization, Clock: execution.Clock, PolicyVersion: execution.PolicyVersion,
		})
		if err != nil {
			t.Fatal(err)
		}
		command, err := NewLastLoginMethodPreferenceCommand(pool, LastLoginMethodPreferenceCommandConfig{
			Execution:   LastLoginMethodPreferenceExecutorConfig{Execution: execution, Sessions: reader, Policy: policy, CSRFKeys: []session.CSRFKey{csrfKey}},
			RequestKeys: keys,
		})
		if err != nil {
			t.Fatal(err)
		}
		key, err := identity.NewIdempotencyKey([]byte("native-preference-command-1"))
		if err != nil {
			t.Fatal(err)
		}
		req := LastLoginMethodPreferenceCommandRequest{Source: get, Kind: session.LastLoginMethodOptIn, RequestKey: key}
		if result, err := command.Preference(ctx, req); !errors.Is(err, session.ErrCSRFDenied) || result.Outcome != identity.CommitOutcomeInvalid {
			t.Fatal("missing synchronizer acquired keyed consent", err)
		}
		req.Proof = proof
		first, err := command.Preference(ctx, req)
		if err != nil || first.Validate() != nil || first.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("keyed opt-in did not commit", first.Outcome, err)
		}
		state(t, true)
		newCookie, _, newProof := issue(t)
		changed := req
		changed.Source, changed.Proof = newCookie, newProof
		var conflict identity.ConflictError
		if result, err := command.Preference(ctx, changed); !errors.As(err, &conflict) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("different authenticating session borrowed the original keyed result", err)
		}
		withdraw := req
		withdraw.Kind = session.LastLoginMethodWithdraw
		withdrawn, err := command.Preference(ctx, withdraw)
		if err != nil || withdrawn.Outcome != identity.CommitOutcomeCommitted || withdrawn.Binding.CommandID == first.Binding.CommandID {
			t.Fatal("distinct operation scope borrowed the opt-in result", withdrawn.Outcome, err)
		}
		state(t, false)
		retry, err := command.Preference(ctx, req)
		if err != nil || retry.Outcome != identity.CommitOutcomeCommitted || retry.Binding != first.Binding {
			t.Fatal("matching retry did not return the original command", retry.Outcome, err)
		}
		state(t, false)
	})
}

func sameRecordForLoginPreference(t *testing.T, current, original session.Session) bool {
	t.Helper()
	candidate, err := current.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	prior, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	candidateCSRF, err := current.CSRFState().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	priorCSRF, err := original.CSRFState().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	return candidate.SessionID == prior.SessionID && candidate.Version == prior.Version && candidate.Lookup == prior.Lookup && candidateCSRF == priorCSRF
}

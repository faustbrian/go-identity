//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func testPasswordTOTPKeyedLastLoginPreferences(t *testing.T, ctx context.Context, pool *database.Pool, execution LastLoginMethodPreferenceExecutorConfig, source session.GetRequest, proof session.CSRFToken) {
	t.Helper()
	x := execution.Execution
	keys, err := kernel.NewRequestKeyConfig("native-totp-keyed-privacy", [32]byte{0x71}, kernel.CommandQueryPolicy{Authorization: x.Authorization, Clock: x.Clock, PolicyVersion: x.PolicyVersion})
	if err != nil {
		t.Fatal(err)
	}
	config := LastLoginMethodPreferenceCommandConfig{Execution: execution, RequestKeys: keys}
	selected, err := NewPasswordTOTPLastLoginMethodPreferenceCommand(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	current, err := execution.Sessions.Get(ctx, source)
	if err != nil || !current.Authenticated {
		t.Fatal("original TOTP cookie denied", err)
	}
	spec, _ := current.Session.Bindings()
	privacy, _ := execution.Policy.Bindings()
	state := func(want bool) {
		t.Helper()
		observation, consent, err := selected.executor.native.ReadLastLoginMethod(ctx, spec.TenantID, spec.UserID, privacy.Namespace, privacy.NoticeVersion)
		if err != nil || consent != want || observation != (session.LastLoginMethodObservation{}) {
			t.Fatal("keyed TOTP preference changed consent or invented observation", consent, want, err)
		}
	}
	request := func(key string, kind session.LastLoginMethodPreferenceKind) LastLoginMethodPreferenceCommandRequest {
		t.Helper()
		id, err := identity.NewIdempotencyKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		return LastLoginMethodPreferenceCommandRequest{Source: source, Proof: proof, RequestKey: id, Kind: kind}
	}
	state(false)
	missing := request("native-totp-missing-proof", session.LastLoginMethodOptIn)
	missing.Proof = session.CSRFToken{}
	if result, err := selected.Preference(ctx, missing); !errors.Is(err, session.ErrCSRFDenied) || result.Outcome != identity.CommitOutcomeInvalid {
		t.Fatal("missing current synchronizer acquired keyed TOTP outcome", err)
	}
	ordinary, err := NewLastLoginMethodPreferenceCommand(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	var denied identity.ForbiddenError
	if result, err := ordinary.Preference(ctx, request("native-totp-ordinary-denial", session.LastLoginMethodOptIn)); !errors.As(err, &denied) || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("ordinary keyed owner admitted current TOTP", err)
	}
	state(false)
	commit := func(req LastLoginMethodPreferenceCommandRequest) identity.CommandResult {
		t.Helper()
		result, err := selected.Preference(ctx, req)
		if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("selected keyed TOTP preference failed", result.Outcome, err)
		}
		return result
	}
	optIn := request("native-totp-original-preference", session.LastLoginMethodOptIn)
	first := commit(optIn)
	state(true)
	clear := optIn
	clear.Kind = session.LastLoginMethodClear
	cleared := commit(clear)
	if cleared.Binding.CommandID == first.Binding.CommandID {
		t.Fatal("clear borrowed opt-in command scope")
	}
	state(true)
	withdraw := optIn
	withdraw.Kind = session.LastLoginMethodWithdraw
	withdrawn := commit(withdraw)
	if withdrawn.Binding.CommandID == first.Binding.CommandID || withdrawn.Binding.CommandID == cleared.Binding.CommandID {
		t.Fatal("withdrawal borrowed another action scope")
	}
	state(false)
	for _, req := range []LastLoginMethodPreferenceCommandRequest{optIn, clear, withdraw} {
		result := commit(req)
		want := first
		if req.Kind == session.LastLoginMethodClear {
			want = cleared
		}
		if req.Kind == session.LastLoginMethodWithdraw {
			want = withdrawn
		}
		if result.Binding != want.Binding || result.AuditEventID != want.AuditEventID {
			t.Fatal("matching TOTP retry changed original outcome identity")
		}
		state(false) // History must never restore a withdrawn observation/consent.
		var audits, events int
		if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, mustCommandBytes(t, result.Binding.CommandID)).Scan(&audits, &events); err != nil || audits != 1 || events != 1 {
			t.Fatal("keyed TOTP retry duplicated original audit/lifecycle", audits, events, err)
		}
	}
	t.Run("current-factor-after-admission", func(t *testing.T) {
		changed := false
		defer func() {
			if !changed {
				return
			}
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version-1 WHERE tenant_id=$1 AND user_id=$2`, string(spec.TenantID), string(spec.UserID)); err != nil {
				t.Error(err)
			}
		}()
		result, err := selected.PreferenceWithAdmission(ctx, request("native-totp-stale-current-factor", session.LastLoginMethodOptIn), func(ctx context.Context, user identity.UserID) error {
			if user != spec.UserID {
				t.Fatal("transport admission lost authenticated self")
			}
			tag, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, string(spec.TenantID), string(spec.UserID))
			if err == nil {
				if tag.RowsAffected() != 1 {
					t.Fatal("fixture did not advance exact current factor")
				}
				changed = true
			}
			return err
		})
		if !errors.As(err, &denied) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("changed current factor acquired keyed preference after admission", err)
		}
		state(false)
	})
	t.Run("required-audit-rollback", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_keyed_totp_preference_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture audit rejection'; END$$;
CREATE TRIGGER reject_keyed_totp_preference_audit BEFORE INSERT ON audit.identity_command_bindings FOR EACH ROW EXECUTE FUNCTION public.reject_keyed_totp_preference_audit()`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_keyed_totp_preference_audit ON audit.identity_command_bindings; DROP FUNCTION public.reject_keyed_totp_preference_audit()`); err != nil {
				t.Error(err)
			}
		}()
		result, err := selected.Preference(ctx, request("native-totp-keyed-audit-rollback", session.LastLoginMethodOptIn))
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("required audit failure committed keyed TOTP preference", err)
		}
		state(false)
	})
}

//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// Reuse the native password/TOTP reader fixture and original current authority.
// This proves protected preference mutation, not public password/TOTP issuance.
func testPasswordTOTPLastLoginPreferences(t *testing.T, ctx context.Context, pool *database.Pool, config SessionServiceConfig, original session.Session, token session.Token) {
	t.Helper()
	for _, source := range []migrations.Source{
		LastLoginMethodErasureMigrationSource{Schema: config.Repository.Schema, Version: 3502},
		LastLoginMethodPreferenceMigrationSource{Schema: config.Repository.Schema, Version: 3503},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install original preference histories", err)
			}
		}
	}
	spec, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(7, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := proof.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFAAndCSRF(spec, original.MFAAuthentication(), csrf)
	if err != nil {
		t.Fatal(err)
	}
	store := func(record session.Session) {
		t.Helper()
		wire, _, err := encodeRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID, wire); err != nil {
			t.Fatal(err)
		}
	}
	store(record)
	defer store(original)
	config.Validation.Clock = clock.System{}
	reader, err := NewMFAPasswordSessionService(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	privacy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "native-totp-preferences", NoticeVersion: "notice-v1", Methods: []session.LoginMethodID{"password", "totp"}, Retention: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	execution := IssueExecutorConfig{
		Repository: config.Repository, Profile: IssueAdmissionConfig(config.Profile),
		Coordinator:   kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}},
		Authorization: revokeQueryPolicy{}, Clock: config.Validation.Clock, PolicyID: "native-totp-privacy", PolicyVersion: 1, AuditRetentionVersion: 1,
	}
	preferenceConfig := LastLoginMethodPreferenceExecutorConfig{Execution: execution, Sessions: reader, Policy: privacy, CSRFKeys: []session.CSRFKey{key}}
	executor, err := NewPasswordTOTPLastLoginMethodPreferenceExecutor(pool, preferenceConfig)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	get := session.GetRequest{TenantID: spec.TenantID, Credential: credential}
	prepare := func(kind session.LastLoginMethodPreferenceKind, csrf session.CSRFToken) (session.LastLoginMethodPreference, identity.CommandBinding, error) {
		t.Helper()
		caller, err := reader.Get(ctx, get)
		if err != nil || !caller.Authenticated {
			t.Fatal("current native password/TOTP cookie denied", err)
		}
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		op, _ := kind.Operation()
		binding := identity.CommandBinding{TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser,
			CommandID: id, CorrelationID: string(id), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion}
		request, err := reader.PrepareLastLoginMethodPreference(caller, binding, kind, privacy, csrf, key)
		return request, binding, err
	}
	state := func(consent bool) {
		t.Helper()
		observation, got, err := executor.native.ReadLastLoginMethod(ctx, spec.TenantID, spec.UserID, "native-totp-preferences", "notice-v1")
		if err != nil || got != consent || observation != (session.LastLoginMethodObservation{}) {
			t.Fatal("preference effect changed consent or invented observation", got, consent, err)
		}
	}
	commit := func(request session.LastLoginMethodPreference) identity.CommandResult {
		t.Helper()
		result, err := executor.Execute(ctx, request)
		if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("protected native password/TOTP preference did not commit", result.Outcome, err)
		}
		return result
	}
	state(false)
	if _, _, err := prepare(session.LastLoginMethodOptIn, session.CSRFToken{}); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("missing current synchronizer prepared TOTP privacy preference", err)
	}
	optIn, binding, err := prepare(session.LastLoginMethodOptIn, proof)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := NewLastLoginMethodPreferenceExecutor(pool, preferenceConfig)
	if err != nil {
		t.Fatal(err)
	}
	var denied identity.ForbiddenError
	if result, err := ordinary.Execute(ctx, optIn); !errors.As(err, &denied) || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("ordinary password owner admitted TOTP preference", err)
	}
	state(false)
	// An ordinary denied command is terminal; select a fresh original command.
	optIn, binding, err = prepare(session.LastLoginMethodOptIn, proof)
	if err != nil {
		t.Fatal(err)
	}
	commit(optIn)
	state(true)
	for _, kind := range []session.LastLoginMethodPreferenceKind{session.LastLoginMethodClear, session.LastLoginMethodWithdraw} {
		request, _, err := prepare(kind, proof)
		if err != nil {
			t.Fatal(err)
		}
		commit(request)
		state(kind == session.LastLoginMethodClear)
	}
	commit(optIn)
	state(false) // Replay must not restore withdrawn consent.
	query := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID}
	if recovered, err := executor.Recover(ctx, query, executor.caller(binding)); err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Binding != binding {
		t.Fatal("TOTP privacy recovery changed the original committed outcome", err)
	}
	state(false)
	for _, mode := range []string{"credential-disabled", "factor-generation-changed", "audit-failure"} {
		t.Run(mode, func(t *testing.T) {
			request, _, err := prepare(session.LastLoginMethodOptIn, proof)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "credential-disabled":
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity.credential_references SET enabled=false WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3`, string(spec.TenantID), string(spec.UserID), spec.Authentication.CredentialID); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := pool.Raw().Exec(ctx, `UPDATE identity.credential_references SET enabled=true WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3`, string(spec.TenantID), string(spec.UserID), spec.Authentication.CredentialID); err != nil {
						t.Error(err)
					}
				}()
			case "factor-generation-changed":
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, string(spec.TenantID), string(spec.UserID)); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version-1 WHERE tenant_id=$1 AND user_id=$2`, string(spec.TenantID), string(spec.UserID)); err != nil {
						t.Error(err)
					}
				}()
			case "audit-failure":
				if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_totp_preference_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture audit rejection'; END$$;
CREATE TRIGGER reject_totp_preference_audit BEFORE INSERT ON audit.identity_command_bindings FOR EACH ROW EXECUTE FUNCTION public.reject_totp_preference_audit()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_totp_preference_audit ON audit.identity_command_bindings; DROP FUNCTION public.reject_totp_preference_audit()`); err != nil {
						t.Error(err)
					}
				}()
			}
			result, err := executor.Execute(ctx, request)
			if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("failed original authority or required lifecycle committed preference", mode, err)
			}
			if mode != "audit-failure" && !errors.As(err, &denied) {
				t.Fatal("changed current authority lost exact denial", mode, err)
			}
			state(false)
		})
	}
	t.Run("keyed-password-TOTP", func(t *testing.T) {
		testPasswordTOTPKeyedLastLoginPreferences(t, ctx, pool, preferenceConfig, get, proof)
	})
	current, err := reader.Get(ctx, get)
	if err != nil || !current.Authenticated || !sameRecordForLoginPreference(t, current.Session, record) {
		t.Fatal("privacy effects changed the original MFA session or synchronizer", err)
	}
}

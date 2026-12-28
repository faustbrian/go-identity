//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestNativeEmailOTPPasswordResetJourney(t *testing.T) {
	for _, mode := range []string{"commit", "wrong-code", "late-rollback"} {
		t.Run(mode, func(t *testing.T) {
			withNativeEmailOTPReset(t, func(f *nativeEmailOTPResetFixture) { testNativeEmailOTPPasswordReset(t, f, mode) })
		})
	}
}

// A real email-OTP reset completion that aborts on a wrong code keeps its
// prepared output unless the coordinator selects aborted preparation
// erasure, which ends it in the aborted terminal write.
func TestNativeEmailOTPPasswordResetAbortedPreparation(t *testing.T) {
	for _, erase := range []bool{false, true} {
		t.Run(strconv.FormatBool(erase), func(t *testing.T) {
			withNativeEmailOTPResetErasure(t, erase, func(f *nativeEmailOTPResetFixture) {
				command := testNativeEmailOTPPasswordReset(t, f, "wrong-code")
				key, _ := base64.RawURLEncoding.DecodeString(string(command))
				var state string
				var started, retained bool
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,preparation_started_generation IS NOT NULL,preparation_ciphertext IS NOT NULL FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, signinTestTenant, key).Scan(&state, &started, &retained); err != nil {
					t.Fatal(err)
				}
				if state != "aborted" || !started || retained == erase {
					t.Fatal("aborted completion preparation did not follow the coordinator selection", erase, state, started, retained)
				}
			})
		})
	}
}

// A completion whose commit is lost stays pending. The owner's reconciler
// leaves it alone while its lease is live and rolls it back once the lease
// expires: no new password, the journal aborted, nothing left to settle.
func TestNativeEmailOTPPasswordResetAbandoned(t *testing.T) {
	withNativeEmailOTPReset(t, func(f *nativeEmailOTPResetFixture) {
		before, err := f.service.base.repository.ReadPasswordCredential(f.ctx, password.CredentialKey{TenantID: signinTestTenant, SubjectID: f.user})
		if err != nil {
			t.Fatal(err)
		}
		command := testNativeEmailOTPPasswordReset(t, f, "abandoned")
		key, _ := base64.RawURLEncoding.Strict().DecodeString(string(command))
		state := func() string {
			t.Helper()
			var value string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, signinTestTenant, key).Scan(&value); err != nil {
				t.Fatal(err)
			}
			return value
		}
		if got := state(); got != "pending" {
			t.Fatal("the lost commit did not leave the completion pending", got)
		}
		reconcile := func() AbandonedCompletionReconcileResult {
			t.Helper()
			var cursor kernel.AbandonedFeatureCursor
			var total AbandonedCompletionReconcileResult
			for range 64 {
				got, page, err := f.service.ReconcileAbandonedEmailOTPResetCompletions(f.ctx, cursor, 8)
				if err != nil {
					t.Fatal("reconcile abandoned completions", err)
				}
				total.Settled, total.InProgress, total.Contended, total.Unsettleable = total.Settled+got.Settled, total.InProgress+got.InProgress, total.Contended+got.Contended, total.Unsettleable+got.Unsettleable
				if !page.More {
					return total
				}
				cursor = page.Next
			}
			t.Fatal("the reconcile pass did not end")
			return total
		}
		if got := reconcile(); got.Settled != 0 || state() != "pending" {
			t.Fatal("a live lease was reconciled", got, state())
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND command_id=$2`, signinTestTenant, key); err != nil {
			t.Fatal(err)
		}
		if got := reconcile(); got.Settled != 1 || got.Contended != 0 || got.Unsettleable != 0 || state() != "aborted" {
			t.Fatal("the abandoned completion was not rolled back", got, state())
		}
		after, err := f.service.base.repository.ReadPasswordCredential(f.ctx, password.CredentialKey{TenantID: signinTestTenant, SubjectID: f.user})
		if err != nil || after.Authority() != before.Authority() || after.EncodedHash().String() != before.EncodedHash().String() {
			t.Fatal("reconciling the abandoned completion changed the password", err)
		}
		if got := reconcile(); got.Settled != 0 {
			t.Fatal("a settled completion was reconciled again", got)
		}
	})
}

// A completion lost before its output was retained keeps only its retained
// declaration (preparation profile 4); the reconciler rolls it back.
func TestNativeEmailOTPPasswordResetAbandonedBeforeRetention(t *testing.T) {
	withNativeEmailOTPReset(t, func(f *nativeEmailOTPResetFixture) {
		before, err := f.service.base.repository.ReadPasswordCredential(f.ctx, password.CredentialKey{TenantID: signinTestTenant, SubjectID: f.user})
		if err != nil {
			t.Fatal(err)
		}
		command := testNativeEmailOTPPasswordReset(t, f, "abandoned-retention")
		key, _ := base64.RawURLEncoding.Strict().DecodeString(string(command))
		var started, held, planned bool
		var profile int16
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT preparation_profile,preparation_started_generation IS NOT NULL,preparation_ciphertext IS NOT NULL,command_plan IS NOT NULL FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND state='pending'`, signinTestTenant, key).Scan(&profile, &started, &held, &planned); err != nil || profile != 4 || !started || held || planned {
			t.Fatal("the lost retention did not leave a started, unattached, declared preparation", profile, started, held, planned, err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND command_id=$2`, signinTestTenant, key); err != nil {
			t.Fatal(err)
		}
		got, _, err := f.service.ReconcileAbandonedEmailOTPResetCompletions(f.ctx, kernel.AbandonedFeatureCursor{}, 64)
		if err != nil || got.Settled != 1 || got.Contended != 0 || got.Unsettleable != 0 {
			t.Fatal("the declared abandoned completion was not rolled back", got, err)
		}
		var state string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, signinTestTenant, key).Scan(&state); err != nil || state != "aborted" {
			t.Fatal("the declared abandoned completion did not end aborted", state, err)
		}
		after, err := f.service.base.repository.ReadPasswordCredential(f.ctx, password.CredentialKey{TenantID: signinTestTenant, SubjectID: f.user})
		if err != nil || after.Authority() != before.Authority() || after.EncodedHash().String() != before.EncodedHash().String() {
			t.Fatal("rolling back the declared completion changed the password", err)
		}
	})
}

func testNativeEmailOTPPasswordReset(t *testing.T, f *nativeEmailOTPResetFixture, mode string) identity.CommandID {
	t.Helper()
	oldSession, err := resetTestSignin(t, f.ctx, f.pool, f.signin, f.signinConfig, f.canonical, []byte(" synthetic-password "))
	if err != nil || oldSession.State != auth.SignInStateAuthenticated {
		t.Fatal("genuine predecessor login", err)
	}
	before, err := f.service.base.repository.ReadPasswordCredential(f.ctx, password.CredentialKey{TenantID: signinTestTenant, SubjectID: f.user})
	if err != nil {
		t.Fatal(err)
	}
	flow := f.browser(t)
	destination, err := otp.NewDestinationInput(f.canonical)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("synthetic-native-email-reset-" + mode))
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "selected-send", Request: authorization.Request{Tenant: signinTestTenant, Action: "identity.otp.send", Subject: authorization.Subject{ID: signinTestActor, Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.otp.send"}}}
	sendRequest := otp.SendRequest{TenantID: signinTestTenant, Caller: caller, Flow: flow, Channel: otp.ChannelEmail, Destination: destination, Purpose: otp.PurposePasswordReset, TargetID: "identity.otp.password-reset", Network: "192.0.2.13", Device: "selected-reset-device", IdempotencyKey: key}
	sent, err := f.service.Send(f.ctx, sendRequest)
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
		t.Logf("selected request command allocated=%t", sent.CommandID != "")
		if sent.CommandID != "" {
			key, _ := base64.RawURLEncoding.DecodeString(string(sent.CommandID))
			var state string
			var started, output, attached bool
			readErr := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(state,'unstarted'),preparation_started_generation IS NOT NULL,preparation_ciphertext IS NOT NULL,command_plan IS NOT NULL FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, signinTestTenant, key).Scan(&state, &started, &output, &attached)
			if readErr == nil {
				t.Logf("selected request journal: state=%s started=%t output=%t attached=%t", state, started, output, attached)
			} else if errors.Is(readErr, pgx.ErrNoRows) {
				t.Log("selected request has no journal row")
			} else {
				t.Logf("selected request journal observation failed: %T", readErr)
			}
		}
		t.Fatal("actual selected request did not commit", err)
	}
	if replay, err := f.service.Send(f.ctx, sendRequest); err != nil || replay != sent {
		t.Fatal("selected send replay changed original acceptance", err)
	}
	code := f.deliveredCode(t)
	if mode == "wrong-code" {
		wrong, _ := auth.NewOneTimeCode("000000")
		a, _ := code.CommandDigest([32]byte{1}, "selected-native-wrong-code")
		b, _ := wrong.CommandDigest([32]byte{1}, "selected-native-wrong-code")
		if a == b {
			wrong, _ = auth.NewOneTimeCode("111111")
		}
		code = wrong
	}
	caller.Request.Action = "identity.otp.password-reset"
	caller.Request.Resource = authorization.Resource{Type: "identity.user"}
	caller.CorrelationID = "selected-completion"
	candidate, err := primitive.NewSecret([]byte(" exact selected replacement password "))
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Destroy()
	request := otp.PasswordResetRequest{TenantID: signinTestTenant, Caller: caller, Flow: flow, SendCommandID: sent.CommandID, Code: code, NewPassword: candidate, Network: sendRequest.Network, Device: sendRequest.Device}
	executor := f.service
	var fault *signinCommitFault
	if mode == "late-rollback" {
		fault = &signinCommitFault{before: true, marker: "password_resets("}
		pool, err := database.Connect(f.ctx, database.Config{DSN: f.pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 3, Configure: func(c *database.PoolConfig) error { c.ConnConfig.DialFunc = fault.dial; return nil }})
		if err != nil {
			t.Fatal(err)
		}
		if err := kernel.ResolveIssuancePrivacy(f.ctx, pool); err != nil {
			t.Fatal("resolve issuance privacy", err)
		}
		defer func() {
			ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := pool.Close(ctx); err != nil {
				t.Error("fault pool cleanup", err)
			}
		}()
		base, err := NewResetService(pool, f.config, f.keys)
		if err != nil {
			t.Fatal(err)
		}
		executor, err = NewEmailOTPResetService(base, f.selected)
		if err != nil {
			t.Fatal(err)
		}
	}
	if mode == "abandoned-retention" {
		// Only the start marker commits: the retention write fails at commit,
		// so the completion keeps its declaration and no output or plan.
		var declared bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='identity.commands'::pg_catalog.regclass AND attname='preparation_declaration' AND NOT attisdropped)`).Scan(&declared); err != nil {
			t.Fatal(err)
		}
		if !declared {
			counter, err := (kernel.CounterPreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 518}).Load(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, counter[len(counter)-1].UpSQL()); err != nil {
				t.Fatal("install the retained declaration column", err)
			}
		}
		config := f.config
		config.Coordinator.RetainResetCompletionDeclarations = true
		base, err := NewResetService(f.pool, config, f.keys)
		if err != nil {
			t.Fatal(err)
		}
		retaining, err := NewEmailOTPResetService(base, f.selected)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.email_reset_lose_retention() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic lost retention'; END $$;
CREATE CONSTRAINT TRIGGER email_reset_lose_retention AFTER UPDATE OF preparation_ciphertext ON identity.commands DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.purpose='identity.otp.password-reset' AND NEW.preparation_ciphertext IS NOT NULL) EXECUTE FUNCTION public.email_reset_lose_retention()`); err != nil {
			t.Fatal(err)
		}
		result, err := retaining.PasswordReset(f.ctx, request)
		if _, dropErr := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER email_reset_lose_retention ON identity.commands; DROP FUNCTION public.email_reset_lose_retention()`); dropErr != nil {
			t.Fatal(dropErr)
		}
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.CommandID == "" {
			t.Fatal("the lost retention was reported committed", err, result.Outcome)
		}
		return result.CommandID
	}
	if mode == "abandoned" {
		// The success audit's commit is lost after the journal claim, the
		// way a crashed worker leaves a completion pending.
		if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.email_reset_abandon() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic lost commit'; END $$;
CREATE CONSTRAINT TRIGGER email_reset_abandon AFTER INSERT ON audit.records DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.outcome=1) EXECUTE FUNCTION public.email_reset_abandon()`); err != nil {
			t.Fatal(err)
		}
		result, err := executor.PasswordReset(f.ctx, request)
		if _, dropErr := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER email_reset_abandon ON audit.records; DROP FUNCTION public.email_reset_abandon()`); dropErr != nil {
			t.Fatal(dropErr)
		}
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.CommandID == "" {
			t.Fatal("the lost commit was reported committed", err, result.Outcome)
		}
		return result.CommandID
	}
	result, err := executor.PasswordReset(f.ctx, request)
	if mode == "commit" {
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.CredentialID != before.Authority().Credential.ID || result.CredentialVersion != before.Authority().Credential.Version+1 || !result.SessionsRevoked {
			t.Logf("selected completion command allocated=%t screenings=%d", result.CommandID != "", *f.screens)
			if result.CommandID != "" {
				command, _ := base64.RawURLEncoding.DecodeString(string(result.CommandID))
				var state string
				var started, output, attached bool
				readErr := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(state,'unstarted'),preparation_started_generation IS NOT NULL,preparation_ciphertext IS NOT NULL,command_plan IS NOT NULL FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, signinTestTenant, command).Scan(&state, &started, &output, &attached)
				if readErr == nil {
					t.Logf("selected completion journal: state=%s started=%t output=%t attached=%t", state, started, output, attached)
				} else if errors.Is(readErr, pgx.ErrNoRows) {
					t.Log("selected completion has no journal row")
				} else {
					t.Logf("selected completion journal observation failed: %T", readErr)
				}
			}
			t.Fatal("actual selected completion did not replace and invalidate sessions", err, result.Outcome)
		}
	} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.SessionsRevoked || result.CredentialVersion != 0 {
		t.Fatal("denied/rolled-back selected reset reported success", err, result.Outcome)
	}
	if result.CommandID == "" {
		t.Fatal("selected attempt lost its server-owned command identity")
	}
	if mode == "late-rollback" && (!fault.hit.Load() || result.Outcome != identity.CommitOutcomeUnknown) {
		t.Fatal("late rollback did not reach actual session-effect commit", err)
	}
	var active, used, failed int
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM `+pgx.Identifier{f.config.Session.Schema, "sessions"}.Sanitize()+` WHERE tenant_id=$1 AND user_id=$2 AND state='active'`, signinTestTenant, f.user).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if mode == "commit" && active != 0 || mode != "commit" && active != 1 {
		t.Fatal("selected reset split password/session effects")
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT used_attempts,failed_attempts,state FROM email_reset_codes.challenges WHERE tenant_id=$1 AND challenge_id=$2`, signinTestTenant, string(sent.CommandID)).Scan(&used, &failed, &state); err != nil {
		t.Fatal(err)
	}
	if used != 1 || mode == "wrong-code" && failed != 1 || mode != "wrong-code" && failed != 0 || mode == "commit" && state != "finalized" {
		t.Fatal("selected OTP attempt count or consumption changed")
	}
	after, err := f.service.base.repository.ReadPasswordCredential(f.ctx, password.CredentialKey{TenantID: signinTestTenant, SubjectID: f.user})
	if err != nil {
		t.Fatal(err)
	}
	if mode != "commit" && (before.Authority() != after.Authority() || before.EncodedHash().String() != after.EncodedHash().String()) {
		t.Fatal("failed selected reset changed password material or authority")
	}
	screens := *f.screens
	recoveryRequest := otp.PasswordResetRecoveryRequest{TenantID: signinTestTenant, Caller: caller, Flow: flow, Recovery: result.Recovery}
	bounded, stop := context.WithTimeout(f.ctx, 3*time.Second)
	defer stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var recovered otp.PasswordResetResult
	for {
		recovered, err = f.service.RecoverPasswordReset(bounded, recoveryRequest)
		if recovered.Outcome != identity.CommitOutcomeInProgress && recovered.Outcome != identity.CommitOutcomeUnknown {
			break
		}
		select {
		case <-ticker.C:
		case <-bounded.Done():
			t.Fatal("original selected outcome did not reconcile", err)
		}
	}
	if mode == "commit" {
		if err != nil || recovered != result {
			t.Fatal("selected committed recovery changed original receipt", err)
		}
	} else {
		if recovered.CommandID != result.CommandID || recovered.Outcome != identity.CommitOutcomeNotCommitted || recovered.SessionsRevoked || recovered.CredentialVersion != 0 {
			t.Fatal("selected denial/rollback recovery changed original outcome", err, recovered.Outcome)
		}
		var unavailable identity.UnavailableError
		var forbidden identity.ForbiddenError
		if err != nil && !errors.As(err, &unavailable) && !errors.As(err, &forbidden) {
			t.Fatal("selected terminal recovery returned an unrelated failure", err)
		}
	}
	if *f.screens != screens {
		t.Fatal("original recovery repeated password screening")
	}
	for range 2 {
		again, _ := f.service.RecoverPasswordReset(f.ctx, recoveryRequest)
		if again != recovered || *f.screens != screens {
			t.Fatal("repeated original recovery changed receipt or rehashed")
		}
	}
	var againUsed, againFailed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT used_attempts,failed_attempts FROM email_reset_codes.challenges WHERE tenant_id=$1 AND challenge_id=$2`, signinTestTenant, string(sent.CommandID)).Scan(&againUsed, &againFailed); err != nil || againUsed != used || againFailed != failed {
		t.Fatal("recovery compared or debited the original code again", err)
	}
	if mode == "wrong-code" {
		testNativeEmailOTPResetExhausted(t, f, request, sent.CommandID)
	}
	if mode == "commit" {
		old, err := resetTestSignin(t, f.ctx, f.pool, f.signin, f.signinConfig, f.canonical, []byte(" synthetic-password "))
		if err != nil || old.State != auth.SignInStateRejected {
			t.Fatal("old password remains usable after selected reset", err)
		}
		fresh, err := resetTestSignin(t, f.ctx, f.pool, f.signin, f.signinConfig, f.canonical, []byte(" exact selected replacement password "))
		if err != nil || fresh.State != auth.SignInStateAuthenticated || fresh.SessionID == oldSession.SessionID {
			t.Fatal("new password cannot issue a distinct genuine session", err)
		}
		testNativeEmailOTPResetErasedRecovery(t, f, sent.CommandID, recoveryRequest)
	}
	return result.CommandID
}

// testNativeEmailOTPResetExhausted spends the remaining attempts with the
// wrong code, then proves the next completion is a definite uncharged
// refusal: reset completion refuses a spent code before any attempt, so it
// never reaches an unknown commit.
func testNativeEmailOTPResetExhausted(t *testing.T, f *nativeEmailOTPResetFixture, request otp.PasswordResetRequest, challenge identity.CommandID) {
	t.Helper()
	for range 2 {
		if result, err := f.service.PasswordReset(f.ctx, request); err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("a wrong reset code was not a definite denial", err, result.Outcome)
		}
	}
	spent := func() (int, int) {
		t.Helper()
		var used, failed int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT used_attempts,failed_attempts FROM email_reset_codes.challenges WHERE tenant_id=$1 AND challenge_id=$2`, signinTestTenant, string(challenge)).Scan(&used, &failed); err != nil {
			t.Fatal(err)
		}
		return used, failed
	}
	if used, failed := spent(); used != 3 || failed != 3 {
		t.Fatal("the reset code was not exhausted by three wrong attempts", used, failed)
	}
	exhausted, err := f.service.PasswordReset(f.ctx, request)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || exhausted.Outcome == identity.CommitOutcomeUnknown || exhausted.Outcome == identity.CommitOutcomeCommitted || exhausted.SessionsRevoked || exhausted.CredentialVersion != 0 {
		t.Fatal("an attempt on an exhausted reset code was not a definite refusal", err, exhausted.Outcome)
	}
	if used, failed := spent(); used != 3 || failed != 3 {
		t.Fatal("an attempt on an exhausted reset code was charged", used, failed)
	}
}

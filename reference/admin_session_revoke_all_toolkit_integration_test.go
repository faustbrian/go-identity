//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

func proveExternalReferenceAdminSessionRevokeAll(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, config reference.StoreConfiguration, policy *referenceAdminSessionRevokeAllPolicy, client *http.Client, base, origin string, messages <-chan string, binary string) {
	t.Helper()
	const profile = "session-revoke-all-external-target"
	const password = "synthetic-registration-password"
	target := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, profile)
	sibling, siblingToken := referencePasswordLogin(t, ctx, f, client, base, origin, nil, config.PasswordSignin.Native, password, profile+"@example.invalid")
	originalToken, err := session.ParseToken(target.cookies[0].Value)
	if err != nil || !sibling.SignedIn || sibling.SessionID == target.sessionID {
		t.Fatal("external bulk revoke requires two genuine independent target sessions")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("cannot observe genuine target sessions", err)
	}
	authenticates := func(token session.Token, sessionID string) bool {
		t.Helper()
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("cannot read original target credential")
		}
		observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil {
			t.Fatal("cannot observe original target session", err)
		}
		if !observed.Authenticated {
			return false
		}
		binding, err := observed.Session.Bindings()
		if err != nil || observed.ValidateAt(time.Now()) != nil || binding.UserID != target.user || binding.SessionID != sessionID {
			t.Fatal("target session lookup returned different authority")
		}
		return true
	}
	if !authenticates(originalToken, target.sessionID) || !authenticates(siblingToken, sibling.SessionID) {
		t.Fatal("both genuine target sessions must authenticate before external bulk revoke")
	}
	readTarget := func() string {
		t.Helper()
		var user string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(u)::text FROM identity.users u WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&user); err != nil {
			t.Fatal("cannot observe the exact target account", err)
		}
		return user
	}
	user := readTarget()
	referenceAdminThroughMFA(t, ctx, client, base, origin, features, workers, messages,
		"session-revoke-all-external-administrator", password, nil,
		func(challenge referenceAdminSigninContinuation) {
			input := struct {
				referenceExternalAdminContinuation
				TargetSubjectID string
				ExpectedCount   uint32
				InitialVersion  uint64
			}{captureExternalAdminContinuation(t, challenge, base), string(target.user), 2, 1}
			runExternalAdminConsumer(t, ctx, binary, input, "TestReferenceAdminSessionRevokeAllLoopback", "IDENTITYTEST_REFERENCE_ADMIN_SESSION_REVOKE_ALL_STDIN",
				"identitytest admin session revoke all verified", "reference_admin_session_revoke_all_test.go:")
		}, func(h organizationTestHuman) {
			if h.user == target.user {
				t.Fatal("external administrator must be a distinct native account")
			}
			policy.actor, policy.target = h.user, target.user
		})
	if authenticates(originalToken, target.sessionID) || authenticates(siblingToken, sibling.SessionID) || readTarget() != user {
		t.Fatal("external bulk revoke did not invalidate both target sessions without changing the global account")
	}
	assertExternalAdminRevokeAllTransitions(t, ctx, f, config, string(target.user))
}

func assertExternalAdminRevokeAllTransitions(t *testing.T, ctx context.Context, f liveStores, config reference.StoreConfiguration, user string) {
	t.Helper()
	journal := pgx.Identifier{config.Session.Native.Execution.Repository.Schema, "admin_set_revocations"}.Sanitize()
	query := `SELECT j.before_version::text,j.subject_version::text,j.revoked_count FROM ` + journal + ` j
		JOIN identity.commands c ON c.command_id=j.command_id AND c.purpose=j.purpose
		JOIN audit.identity_command_bindings b ON b.command_id=c.command_id
		JOIN audit.records a ON a.record_id=b.event_id AND a.outcome=$1
		JOIN public.identity_outbox_bindings o ON o.command_id=c.command_id
		WHERE j.tenant_id=$2 AND j.user_id=$3 AND j.purpose='identity.admin.session-revoke-all'
		ORDER BY j.subject_version`
	rows, err := f.pool.Raw().Query(ctx, query, int64(audit.OutcomeSucceeded), otpTenant, user)
	if err != nil {
		t.Fatal("cannot observe bulk command, audit and event custody", err)
	}
	defer rows.Close()
	for i, want := range [2]int64{2, 0} {
		var before, after string
		var count int64
		if !rows.Next() || rows.Scan(&before, &after, &count) != nil ||
			before != [2]string{"0", "1"}[i] || after != [2]string{"1", "2"}[i] || count != want {
			t.Fatal("external bulk client did not retain both correlated native transitions")
		}
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatal("external bulk client produced additional transitions or an incomplete observation")
	}
}

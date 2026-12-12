//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func proveExternalReferenceAdminUserStatus(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, config reference.StoreConfiguration, policy *referenceUserStatusAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string, binary string) {
	t.Helper()
	const profile = "status-external-target"
	const password = "synthetic-registration-password"
	target := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, profile)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("load the native session owner", err)
	}
	oldToken, err := session.ParseToken(target.cookies[0].Value)
	if err != nil {
		t.Fatal("original target session is missing", err)
	}
	authenticates := func(token session.Token, sessionID string) bool {
		t.Helper()
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("cannot observe genuine target credential", err)
		}
		result, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil {
			t.Fatal("cannot observe original target session", err)
		}
		if !result.Authenticated {
			return false
		}
		binding, err := result.Session.Bindings()
		if err != nil || result.ValidateAt(time.Now()) != nil || binding.UserID != target.user || binding.SessionID != sessionID {
			t.Fatal("target session lookup returned different authority")
		}
		return true
	}
	type targetState struct {
		status             identity.Status
		version, authority uint64
	}
	readTarget := func() targetState {
		t.Helper()
		var status identity.Status
		var version, authority string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT status,version::text,authority_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&status, &version, &authority); err != nil {
			t.Fatal("cannot observe the genuine target account", err)
		}
		v, versionErr := strconv.ParseUint(version, 10, 64)
		a, authorityErr := strconv.ParseUint(authority, 10, 64)
		if versionErr != nil || authorityErr != nil || v == 0 || a == 0 {
			t.Fatal("target versions are not canonical positive integers")
		}
		return targetState{status, v, a}
	}
	before := readTarget()
	if before.status != identity.StatusActive || !authenticates(oldToken, target.sessionID) {
		t.Fatal("the target must be active with a genuine session before ban")
	}
	referenceAdminThroughMFA(t, ctx, client, base, origin, features, workers, messages,
		"status-external-administrator", password, nil,
		func(challenge referenceAdminSigninContinuation) {
			input := struct {
				referenceExternalAdminContinuation
				TargetSubjectID string
				BeforeVersion   uint64
			}{captureExternalAdminContinuation(t, challenge, base), string(target.user), before.version}
			runExternalAdminConsumer(t, ctx, binary, input, "TestReferenceAdminUserStatusLoopback", "IDENTITYTEST_REFERENCE_ADMIN_USER_STATUS_STDIN",
				"identitytest admin user status verified", "reference_admin_user_status_test.go:")
		}, func(h organizationTestHuman) {
			if h.user == target.user {
				t.Fatal("external status administrator must be a distinct native account")
			}
			policy.actor, policy.target = h.user, target.user
		})
	if readTarget() != (targetState{identity.StatusActive, before.version + 2, before.authority + 2}) || authenticates(oldToken, target.sessionID) {
		t.Fatal("ban/unban did not advance exact authority or revived the original session")
	}
	assertExternalAdminUserStatusEffects(t, ctx, f, target.user, before.version, before.authority)
	fresh, token := referencePasswordLogin(t, ctx, f, client, base, origin, nil, config.PasswordSignin.Native, password, profile+"@example.invalid")
	if !fresh.SignedIn || fresh.SessionID == target.sessionID || token == oldToken || !authenticates(token, fresh.SessionID) || authenticates(oldToken, target.sessionID) {
		t.Fatal("unban did not permit a fresh signin while keeping the original session denied")
	}
}

func assertExternalAdminUserStatusEffects(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, version, authority uint64) {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT c.operation,c.authority_version::text,c.aggregate_version::text FROM identity.status_cascades c
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.state='pending' AND j.state='committed'
 AND c.operation IN ('identity.admin.user-ban','identity.admin.user-unban') ORDER BY c.aggregate_version`, otpTenant, string(user))
	if err != nil {
		t.Fatal("cannot observe native status commands and cascade effects", err)
	}
	defer rows.Close()
	for i, operation := range [2]string{"identity.admin.user-ban", "identity.admin.user-unban"} {
		var name, actualAuthority, actualVersion string
		step := uint64(i + 1)
		if !rows.Next() || rows.Scan(&name, &actualAuthority, &actualVersion) != nil || name != operation ||
			actualAuthority != strconv.FormatUint(authority+step, 10) || actualVersion != strconv.FormatUint(version+step, 10) {
			t.Fatal("native ban/unban did not record both exact pending cascades")
		}
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatal("keyed repeat produced additional transitions or an incomplete observation")
	}
}

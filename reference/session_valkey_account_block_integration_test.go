//go:build integration

package reference_test

import (
	"context"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceSessionValkeyAccountBlockLostInvalidation(t *testing.T) {
	if os.Getenv("IDENTITY_REFERENCE_SESSION_CACHE_FIXTURE") == "" {
		t.Skip("requires an explicit owned local TLS Valkey fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	f := newReferenceAPIKeyAccountBlockFixture(t, ctx)
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, f.client, f.origin, f.origin, f.features, f.workers, f.messages, "session-valkey-block-administrator")
	native, err := f.features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, native, actorCookies, actorCSRF)
	target := registerReferenceOrganizationHuman(t, ctx, f.client, f.origin, f.origin, f.features, f.workers, f.messages, "session-valkey-block-target")
	if actor.user == target.user {
		t.Fatal("session account-block witness requires independent genuine administrator and password target")
	}
	f.policy.status.actor, f.policy.status.target = actor.user, target.user
	admin, err := f.features.UserStatusAdministration()
	if err != nil {
		t.Fatal(err)
	}
	synchronizer, err := session.ParseCSRFToken(actorCSRF)
	if err != nil {
		t.Fatal(err)
	}
	var status identity.Status
	var storedVersion, storedAuthority string
	if err := f.live.pool.Raw().QueryRow(ctx, `SELECT status,version::text,authority_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&status, &storedVersion, &storedAuthority); err != nil || status != identity.StatusActive {
		t.Fatal("genuine session owner did not begin active", err)
	}
	version, versionErr := strconv.ParseUint(storedVersion, 10, 64)
	authority, authorityErr := strconv.ParseUint(storedAuthority, 10, 64)
	if versionErr != nil || authorityErr != nil || version == 0 || authority == 0 {
		t.Fatal("genuine session owner has invalid original status authority")
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-session-valkey-account-block"))
	if err != nil {
		t.Fatal(err)
	}
	ban := reference.AdminUserStatusRequest{
		TenantID: otpTenant, Bearer: auth.NewBearerCredential(actorCookies[0].Value), CSRF: synchronizer,
		Key: key, UserID: target.user, ExpectedVersion: version, ExpectedAuthorityVersion: authority, Reason: "security",
	}
	effects := func() [4]int {
		t.Helper()
		var result [4]int
		if err := f.live.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.admin.user-ban'),(SELECT count(*) FROM identity.status_cascades WHERE tenant_id=$1 AND user_id=$2),(SELECT count(*) FROM identity.status_consumers c JOIN identity.status_cascades s USING(tenant_id,cascade_id) WHERE s.tenant_id=$1 AND s.user_id=$2)`, otpTenant, string(target.user)).Scan(&result[0], &result[1], &result[2], &result[3]); err != nil {
			t.Fatal("session account-block effect snapshot unavailable", err)
		}
		return result
	}

	// Keep protected administration on its original MFA graph. Only ordinary
	// session reads select the real TLS projection over the same native stores.
	proof := newReferenceSessionCacheProof(t)
	c := f.config
	selectedSession := *c.Session
	c.Session = &selectedSession
	proof.configure(t, &c)
	deps := f.deps
	deps.PostgreSQL = proof.tracePrimary(t, ctx, f.live.pool)
	_, features := composeReferenceAPIKeyGraph(t, c, deps, []deliverypg.WorkerConfig{f.worker})
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("session account-block selected TLS Valkey graph initialization", err)
	}
	selected, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	attributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	var token session.Token
	for _, cookie := range target.cookies {
		if cookie.Name == attributes.Name {
			token, err = session.ParseToken(cookie.Value)
			if err != nil {
				t.Fatal("genuine target session credential malformed")
			}
		}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal("genuine target did not deliver original session credential custody")
	}
	request := session.GetRequest{TenantID: otpTenant, Credential: credential}
	before := proof.reads.Load()
	first, err := selected.Get(ctx, request)
	if err != nil {
		t.Fatal("session account-block initial selected read failed", err)
	}
	if !first.Authenticated || first.ValidateAt(time.Now()) != nil {
		t.Fatal("session account-block warmup did not obtain genuine primary admission")
	}
	if proof.reads.Load() <= before {
		t.Fatal("session account-block warmup did not observe the selected native primary lookup")
	}
	if first.ValidUntil().After(time.Now().Add(20 * time.Second)) {
		t.Fatal("session account-block warmup extended the native primary evidence window")
	}
	binding, err := first.Session.Bindings()
	if err != nil || binding.TenantID != otpTenant || binding.UserID != target.user || binding.SessionID != target.sessionID {
		t.Fatal("session account-block warmup changed the original target identity")
	}
	originalDeadline := first.ValidUntil()
	assertWarm := func() {
		t.Helper()
		before := proof.reads.Load()
		warm, err := selected.Get(ctx, request)
		if err != nil || !warm.Authenticated || warm.ValidateAt(time.Now()) != nil || !warm.ValidUntil().Equal(originalDeadline) || proof.reads.Load() != before {
			t.Fatal("session account-block witness lost or renewed its exact original warm projection", err)
		}
		observed, err := warm.Session.Bindings()
		if err != nil || !reflect.DeepEqual(observed, binding) {
			t.Fatal("warm session projection changed the target's original bindings")
		}
	}
	assertWarm()
	baseline := effects()
	blockedAt := time.Now()
	blocked, err := admin.AdminUserBan(ctx, ban)
	if err != nil || blocked.CommitOutcome != identity.CommitOutcomeCommitted || blocked.CommandID == "" || blocked.User.ID != target.user || blocked.User.Status != identity.StatusBanned || blocked.User.Version != version+1 || blocked.Revocation.AuthorityVersion != authority+1 || blocked.Revocation.Status != identity.RevocationPending || len(blocked.Revocation.Owners) != 12 {
		t.Fatal("real administrative session account block did not commit the original target", err)
	}
	afterBan := effects()
	if afterBan != [4]int{baseline[0] + 1, baseline[1] + 1, baseline[2] + 1, baseline[3] + 12} {
		t.Fatal("session account block did not persist exactly one keyed command and pending cascade")
	}
	// No invalidation callback or cascade worker is delivered. A warm read must
	// still use the original projection; it cannot renew the source deadline.
	assertWarm()
	replayed, err := admin.AdminUserBan(ctx, ban)
	if err != nil || !reflect.DeepEqual(replayed, blocked) || effects() != afterBan {
		t.Fatal("exact session account-block replay changed its receipt or added effects", err)
	}
	assertWarm()

	timer := time.NewTimer(time.Until(originalDeadline) + 20*time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("original session projection deadline exceeded the witness budget")
	case <-timer.C:
	}
	if first.ValidateAt(time.Now()) == nil {
		t.Fatal("original session admission remained valid after its exclusive deadline")
	}
	for range 2 {
		before := proof.reads.Load()
		denied, err := selected.Get(ctx, request)
		if err != nil || !reflect.DeepEqual(denied, session.GetResult{}) || proof.reads.Load() <= before || time.Since(blockedAt) > 30*time.Second {
			t.Fatal("expired warm projection did not deny banned primary authority without a principal within 30 seconds", err)
		}
	}
	denied, err := native.Get(ctx, request)
	if err != nil || !reflect.DeepEqual(denied, session.GetResult{}) || time.Since(blockedAt) > 30*time.Second || effects() != afterBan {
		t.Fatal("session account block admitted native fallback or changed effects after the original deadline", err)
	}
}

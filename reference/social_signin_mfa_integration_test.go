//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

func TestNativeSocialSigninTokenMFAChallenge(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCNativeSignin: true, socialOIDCNativeMode: "token-mfa", mfaEnrollment: true}, true)
}

// proveNativeSocialSigninTokenMFA drives the composed signin-token path for a
// linked user with an enrolled TOTP factor through real PostgreSQL: the
// signin ends with the sealed mfa-required output (audited step_up_required) and
// its single derived challenge persists the continuation and child. It covers
// a fresh commit (bearer once), replay (no bearer, same continuation),
// concurrent duplicates, a factor generation that moves before the challenge
// applies, a consumed browser and an expired window, each without effects.
func proveNativeSocialSigninTokenMFA(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, owner *oauthpg.SigninService, plain *oauthpg.SigninCompletionService, r oauth.SigninStartRequest, f *nativeSigninCompletionFixture) {
	t.Helper()
	db := d.PostgreSQL.Raw()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(sql, err)
		}
	}
	issuer := c.PasswordSignup.Issuer
	issuer.Audience = c.PasswordSignin.Native.Profile.Audience
	issuer.Crypto.Limits.MaxCaveats = 16
	service, err := plain.WithMFA(oauthpg.SigninMFAConfig{AllowedMethods: []string{"totp"}, Lifetime: time.Minute, MaxAttempts: 3, IssuerURL: r.Origin, Issuer: issuer, Custody: c.PasswordSignup.Preparation})
	if err != nil {
		t.Fatal("OAuth MFA composition", err)
	}
	// The OAuth origin is not in the Reference catalog yet; install the owned
	// expansion directly and prove readiness refuses without it.
	if err := service.CheckMFAReadiness(ctx); err == nil {
		t.Fatal("readiness admitted OAuth MFA before its origin expansion")
	}
	steps, err := (mfapg.OAuthContinuationMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3, ValidationVersion: 4}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps[len(steps)-2:] {
		exec(step.UpSQL())
	}
	if err := service.CheckMFAReadiness(ctx); err != nil {
		t.Fatal("readiness refused the installed OAuth origin", err)
	}
	seedOAuthMFATOTP(t, ctx, c, d, f.user)

	startWith := func(key string) oauth.SigninStartResult {
		t.Helper()
		request := r
		request.TokenMode = true
		request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		out, err := owner.SigninStart(ctx, request)
		if err != nil || out.State == "" {
			t.Fatal("token-mode start", key, err)
		}
		return out
	}
	// A replay presents the exact original token: each signature is fresh.
	var tokensMu sync.Mutex
	tokens := map[string][]byte{}
	present := func(key string, out oauth.SigninStartResult, subject string) (oauth.SigninCallbackResult, error) {
		idempotency, err := identity.NewIdempotencyKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		tokensMu.Lock()
		token, ok := tokens[key]
		if !ok {
			token = f.provider.platformIDToken(t, subject, out.Nonce)
			tokens[key] = token
		}
		tokensMu.Unlock()
		return service.SigninToken(ctx, oauth.SigninTokenRequest{TenantID: r.TenantID, Provider: r.Provider, State: out.State, Credential: oauth.TokenCredential{IDToken: token, Audience: referencePlatformAudience}, IdempotencyKey: idempotency, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device})
	}
	reason := func(command identity.CommandID) string {
		t.Helper()
		raw, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal(err)
		}
		var code string
		if err := db.QueryRow(ctx, `SELECT convert_from(r.canonical_record,'UTF8')::jsonb->>'reason_code' FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id WHERE b.tenant_id=$1 AND b.command_id=$2 AND r.action='identity.oauth.handle_callback'`, string(r.TenantID), raw).Scan(&code); err != nil {
			t.Fatal("signin audit", command, err)
		}
		return code
	}
	continuations := func(signin identity.CommandID) int {
		t.Helper()
		raw, err := base64.RawURLEncoding.DecodeString(string(signin))
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM identity_mfa.continuations WHERE tenant_id=$1 AND origin_purpose='identity.oauth.callback' AND origin_command_id=$2`, string(r.TenantID), raw).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	noSession := func(result oauth.SigninCallbackResult) bool {
		return result.Session.Token == (session.Token{}) && result.CSRFToken == (session.CSRFToken{})
	}
	withChallengeHook := func(action string, run func()) {
		t.Helper()
		exec(`CREATE FUNCTION public.oauth_mfa_test_hook() RETURNS trigger LANGUAGE plpgsql AS $hook$ BEGIN ` + action + `; RETURN NEW; END $hook$`)
		exec(`CREATE TRIGGER oauth_mfa_test_hook AFTER INSERT ON identity.commands FOR EACH ROW WHEN (NEW.purpose='identity.oauth.mfa-challenge') EXECUTE FUNCTION public.oauth_mfa_test_hook()`)
		defer exec(`DROP TRIGGER oauth_mfa_test_hook ON identity.commands; DROP FUNCTION public.oauth_mfa_test_hook()`)
		run()
	}

	// A redirect callback cannot hand the challenge bearer to the browser, so
	// an enrolled user is refused like any other account there: no session,
	// no challenge and no continuation stranded behind the signin.
	redirect := func() {
		t.Helper()
		request := r
		request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("oauth-mfa-redirect"))
		if err != nil {
			t.Fatal(err)
		}
		start, err := owner.SigninStart(ctx, request)
		if err != nil || start.RedirectURI.String() == "" {
			t.Fatal("redirect-mode start", err)
		}
		challenges := func() int {
			t.Helper()
			var n int
			if err := db.QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.oauth.mfa-challenge'`, string(r.TenantID)).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := challenges()
		subject := "stable-provider-subject"
		f.provider.authorizeSubject.Store(&subject)
		defer f.provider.authorizeSubject.Store(nil)
		client := *f.provider.server.Client()
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		authorize, err := http.NewRequestWithContext(ctx, http.MethodGet, start.RedirectURI.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(authorize)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		location, err := url.Parse(response.Header.Get("Location"))
		if err != nil || response.StatusCode != http.StatusSeeOther {
			t.Fatal("provider authorization did not return a code", response.StatusCode, err)
		}
		parsed, err := oauth.ParseQueryCallback(ctx, location.RawQuery, c.SocialOAuth.Providers[0].Profile())
		if err != nil {
			t.Fatal(err)
		}
		defer parsed.Destroy()
		out, err := service.Callback(ctx, oauth.SigninCallbackRequest{Callback: parsed, TenantID: r.TenantID, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device})
		if err == nil || out.MFA != nil || !noSession(out) || out.Session.CommandID == "" || continuations(out.Session.CommandID) != 0 {
			t.Fatal("a redirect callback stranded an OAuth MFA challenge or issued a session", err, out.MFA != nil)
		}
		if challenges() != before {
			t.Fatal("a redirect callback committed an OAuth MFA challenge")
		}
	}
	redirect()

	// Refusals first: none of them consumes the original browser, so every
	// partition shares it. Each transaction has its own signin.
	moved, second, expired, unlinked := startWith("oauth-mfa-moved"), startWith("oauth-mfa-second"), startWith("oauth-mfa-expired"), startWith("oauth-mfa-unlinked")
	first := startWith("oauth-mfa-first")

	// Moved factor generation between the sealed output and the challenge.
	withChallengeHook(`UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=NEW.tenant_id`, func() {
		out, err := present("oauth-mfa-moved-key", moved, "stable-provider-subject")
		if err == nil || out.MFA != nil || !noSession(out) || out.Session.CommandID == "" || continuations(out.Session.CommandID) != 0 {
			t.Fatal("challenge admitted a moved factor generation or kept effects", err)
		}
		if reason(out.Session.CommandID) != "step_up_required" {
			t.Fatal("refused challenge changed the signin audit")
		}
	})

	// Expired window: the challenge applies after its one-second continuation.
	short, err := plain.WithMFA(oauthpg.SigninMFAConfig{AllowedMethods: []string{"totp"}, Lifetime: time.Second, MaxAttempts: 3, IssuerURL: r.Origin, Issuer: issuer, Custody: c.PasswordSignup.Preparation})
	if err != nil {
		t.Fatal(err)
	}
	withChallengeHook(`PERFORM pg_sleep(2)`, func() {
		idempotency, _ := identity.NewIdempotencyKey([]byte("oauth-mfa-expired-key"))
		out, err := short.SigninToken(ctx, oauth.SigninTokenRequest{TenantID: r.TenantID, Provider: r.Provider, State: expired.State, Credential: oauth.TokenCredential{IDToken: f.provider.platformIDToken(t, "stable-provider-subject", expired.Nonce), Audience: referencePlatformAudience}, IdempotencyKey: idempotency, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device})
		if err == nil || out.MFA != nil || out.Session.CommandID == "" || continuations(out.Session.CommandID) != 0 {
			t.Fatal("challenge applied after its window or kept effects", err)
		}
	})

	// A user whose enrolled factors include none an OAuth signin can
	// complete (no confirmed TOTP) is refused like any other account before
	// anything is sealed: no continuation is ever committed for it.
	nonTOTP := startWith("oauth-mfa-non-totp")
	exec(`UPDATE identity_mfa.totp_factors SET state=1,confirmed_at=NULL WHERE tenant_id=$1 AND user_id=$2`, string(r.TenantID), string(f.user))
	stranded, err := present("oauth-mfa-non-totp-key", nonTOTP, "stable-provider-subject")
	exec(`UPDATE identity_mfa.totp_factors SET state=2,confirmed_at=clock_timestamp() WHERE tenant_id=$1 AND user_id=$2`, string(r.TenantID), string(f.user))
	if !errors.As(err, new(identity.ForbiddenError)) || stranded.MFA != nil || !noSession(stranded) || continuations(stranded.Session.CommandID) != 0 || reason(stranded.Session.CommandID) != "not_authorized" {
		t.Fatal("a user without an OAuth-completable factor was handed a continuation or a session", err)
	}

	// An ordinary account refusal keeps not_authorized.
	refused, err := present("oauth-mfa-unlinked-key", unlinked, "unlinked-provider-subject")
	if !errors.As(err, new(identity.ForbiddenError)) || refused.MFA != nil || reason(refused.Session.CommandID) != "not_authorized" {
		t.Fatal("unlinked subject was not an ordinary audited refusal", err)
	}

	// Fresh commit raced at the challenge: the first invocation's challenge
	// reservation is held uncommitted for a second while a duplicate of the
	// same key and token arrives after the signin ended. The duplicate builds
	// its own random continuation, loses the derived command with a conflict
	// and reports the original through existingChallenge. Exactly one
	// response carries the bearer, and one continuation exists.
	before := func() int {
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.oauth.callback' AND state='aborted'`, string(r.TenantID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var fresh *oauth.SigninMFAChallenge
	var consumed oauth.SigninCallbackResult
	var consumedErr error
	withChallengeHook(`PERFORM pg_sleep(1)`, func() {
		ended := before()
		var winner oauth.SigninCallbackResult
		var winnerErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			winner, winnerErr = present("oauth-mfa-first-key", first, "stable-provider-subject")
		}()
		deadline := time.Now().Add(20 * time.Second)
		for before() == ended && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		// Another signin on the same browser seals its own mfa-required
		// output while the first challenge still holds the browser; its own
		// challenge then finds the browser consumed.
		other := make(chan struct{})
		go func() {
			defer close(other)
			consumed, consumedErr = present("oauth-mfa-second-key", second, "stable-provider-subject")
		}()
		duplicate, duplicateErr := present("oauth-mfa-first-key", first, "stable-provider-subject")
		<-done
		<-other
		if winnerErr != nil || winner.MFA == nil || winner.MFA.Replayed || winner.MFA.Proof == (capability.Proof{}) || !noSession(winner) {
			t.Fatal("the first invocation did not commit its challenge with the bearer", winnerErr)
		}
		fresh = winner.MFA
		var unknown identity.UnknownCommitError
		t.Logf("raced duplicate: err=%v replayed=%v", duplicateErr, duplicate.MFA != nil && duplicate.MFA.Replayed)
		switch {
		case duplicateErr == nil:
			if duplicate.MFA == nil || !duplicate.MFA.Replayed || duplicate.MFA.Proof != (capability.Proof{}) || duplicate.MFA.ContinuationID != fresh.ContinuationID {
				t.Fatal("the raced duplicate disclosed a bearer or another continuation")
			}
		case errors.As(duplicateErr, &unknown):
		default:
			t.Fatal("the raced duplicate failed", duplicateErr)
		}
	})
	if reason(fresh.SigninCommandID) != "step_up_required" || continuations(fresh.SigninCommandID) != 1 {
		t.Fatal("mfa-required signin audit or continuation wrong")
	}
	// Sequential and concurrent replays return the same continuation without
	// a bearer and create nothing.
	replayed, err := present("oauth-mfa-first-key", first, "stable-provider-subject")
	if err != nil || replayed.MFA == nil || !replayed.MFA.Replayed || replayed.MFA.Proof != (capability.Proof{}) || replayed.MFA.ContinuationID != fresh.ContinuationID {
		t.Fatal("replay did not converge on the original continuation", err)
	}
	var wg sync.WaitGroup
	results := make([]oauth.SigninCallbackResult, 3)
	errs := make([]error, 3)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = present("oauth-mfa-first-key", first, "stable-provider-subject")
		}(i)
	}
	wg.Wait()
	for i := range results {
		if errs[i] != nil || results[i].MFA == nil || results[i].MFA.Proof != (capability.Proof{}) || results[i].MFA.ContinuationID != fresh.ContinuationID {
			t.Fatal("concurrent replay disclosed a bearer or another continuation", errs[i])
		}
	}
	if continuations(fresh.SigninCommandID) != 1 {
		t.Fatal("replays created another continuation")
	}

	// Consumed browser: the first challenge consumed it, so the other
	// signin's challenge is refused without a continuation.
	err = consumedErr
	if !errors.As(err, new(identity.ForbiddenError)) || consumed.MFA != nil || !noSession(consumed) || consumed.Session.CommandID == "" || continuations(consumed.Session.CommandID) != 0 {
		t.Fatal("challenge reused a consumed browser", err)
	}
	// The signin itself reached the sealed mfa-required output, so the
	// refusal came from the challenge's browser reservation.
	if reason(consumed.Session.CommandID) != "step_up_required" {
		t.Fatal("consumed-browser refusal happened before the challenge")
	}
}

// seedOAuthMFATOTP enrolls one confirmed TOTP factor for the linked user.
func seedOAuthMFATOTP(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, user identity.UserID) {
	t.Helper()
	id, _ := identity.NewCommandID()
	idBytes, _ := base64.RawURLEncoding.DecodeString(string(id))
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	placeholderContext, err := envelope.NewContext(map[string]string{"fixture": "oauth-mfa-enrollment-placeholder"})
	if err != nil {
		t.Fatal(err)
	}
	placeholder, err := crypto.Encrypt(ctx, envelope.EncryptRequest{KeyReference: "issue-envelope", Context: placeholderContext, Plaintext: []byte("oauth mfa fixture placeholder")})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := placeholder.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	db := d.PostgreSQL.Raw()
	var confirmed int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=2 AND confirmed_at IS NOT NULL`, otpTenant, user).Scan(&confirmed); err != nil {
		t.Fatal(err)
	}
	if confirmed > 0 {
		return
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,'identity.mfa.enable',decode(repeat('02',32),'hex'),1,decode('01','hex'))`, []any{idBytes, otpTenant}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,'identity.mfa.enable')`, []any{idBytes, otpTenant}},
		{`UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=1 WHERE tenant_id=$1 AND user_id=$2`, []any{otpTenant, user}},
		{`INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at) VALUES($1,$2,$3,2,1,1,'SHA1',6,30,1,'reference-fixture',$5,$4,'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',clock_timestamp())`, []any{otpTenant, user, "AwMDAwMDAwMDAwMDAwMDAw", idBytes, encoded}},
	} {
		if _, err := db.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed OAuth MFA TOTP enrollment", err)
		}
	}
	_ = c
}

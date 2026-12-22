//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
	database "github.com/faustbrian/go-postgres"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// Only the external provider verification is a deliberate trust-edge fixture.
// HTTPS routing, original-flow issuance, rate/risk custody and password/session
// commitment use their native owners against the isolated PostgreSQL primary.
func TestNativeSigninCaptchaHTTPIntegration(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "signin captcha HTTPS", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		_, config := signinCaptchaServiceFixture(t, pool, signup)
		seedNativeBearerFactors(t, ctx, pool)
		original, _, _, _ := nativeSigninFlow(t)
		original.TenantID, original.Caller.Request.Tenant, original.Caller.Request.Subject.ID = signinTestTenant, signinTestTenant, signinTestActor
		original.Identifier, original.Network = "person@EXAMPLE.test", "127.0.0.1"
		issuanceHistory, err := (sessionpg.PreAuthIssueMigrationSource{Schema: config.Session.Schema, Version: 95}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range issuanceHistory {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("native pre-auth issuance history", err)
			}
		}
		issued := issueNativeBearerPreAuth(t, ctx, pool, config, "identity.password.signin", original.Remember)
		flow, err := issued.Flow.Bindings()
		if err != nil {
			t.Fatal("original CAPTCHA signin flow", err)
		}
		flowToken, err := issued.Token.Reveal()
		if err != nil {
			t.Fatal("original CAPTCHA signin cookie unavailable")
		}
		original.PreAuthID, original.Cookie = flow.Binding.ID, bearerauth.NewBearerCredential(flowToken)
		flowCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
		if err != nil {
			t.Fatal(err)
		}
		deviceCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
		if err != nil {
			t.Fatal(err)
		}
		deviceKey, err := session.NewBrowserDeviceKey(1, bytes.Repeat([]byte{92}, 32))
		if err != nil {
			t.Fatal(err)
		}
		deviceConfig := session.BrowserDeviceConfig{Namespace: "signin-captcha-native", Keys: []session.BrowserDeviceKey{deviceKey}, ActiveVersion: 1, Lifetime: time.Hour, Cookie: deviceCookie}
		codec, err := session.NewBrowserDeviceCodec(deviceConfig)
		if err != nil {
			t.Fatal(err)
		}
		device, err := codec.Issue(ctx, time.Now(), original.TenantID, original.Origin)
		if err != nil {
			t.Fatal("original browser device", err)
		}
		deviceResponse := &http.Response{Header: http.Header{"Set-Cookie": []string{device.CookieHeader()}}}
		deviceCookies := deviceResponse.Cookies()
		if len(deviceCookies) != 1 {
			t.Fatal("original browser device cookie unavailable")
		}
		original.Device = device.DeviceID()
		captcha, admission, verifications, fallbackReads := signinCaptchaRiskOwnerFixture(t, ctx, pool, original)
		config.Risk = admission
		var comparisons, captchaClockReads atomic.Int32
		issuerClock := captcha.Issuer.Clock
		captcha.Issuer.Clock = func() time.Time { captchaClockReads.Add(1); return issuerClock() }
		config.Verifier.Now = func() time.Time {
			if verifications.Load() != 2 {
				t.Error("password comparison preceded the valid selected CAPTCHA")
			}
			comparisons.Add(1)
			return time.Now()
		}
		service, err := NewSigninServiceWithCaptcha(pool, config, captcha)
		if err != nil {
			t.Fatal("native CAPTCHA signin composition", err)
		}
		setup, stopSetup := context.WithTimeout(context.WithoutCancel(ctx), passwordFixtureSetupTimeout(t))
		for _, migration := range []ratepg.Migration{ratepg.SchemaMigration(), ratepg.AtomicSchemaMigration()} {
			if _, err := pool.Raw().Exec(setup, migration.Up); err != nil {
				stopSetup()
				t.Fatal("CAPTCHA signin rate migration", err)
			}
		}
		stopSetup()
		backend, err := ratepg.NewStrict(pool.Raw(), ratepg.StrictOptions{Options: ratepg.Options{Timeout: time.Second, LockTimeout: time.Second, Clock: ratepg.ServerClock}, RollbackTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: backend, Namespace: "signin-captcha-native", IdentifierKey: [32]byte{91}, Now: time.Now, MaximumDuration: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer rate.Close()
		network := identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "identity.test", TenantID: original.TenantID}}}
		httpConfig := passwordhttp.SigninConfig{Network: network, Service: service, Rate: rate, Origin: identityhttp.Origin(original.Origin), CallbackURL: original.CallbackURL, Lifetime: session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute}, FlowCookie: flowCookie, SessionCookie: config.Issuance.Cookie, Device: deviceConfig, ActorID: identity.ActorID(original.Caller.Request.Subject.ID), PolicyRevision: original.Caller.PolicyRevision, Audience: config.Profile.Audience, Now: time.Now, MaximumDuration: 5 * time.Second}
		feature, err := passwordhttp.NewFeatureWithSigninCaptcha(passwordhttp.FeatureConfig{Signin: &httpConfig})
		if err != nil {
			t.Fatal("selected CAPTCHA signin HTTP composition", err)
		}
		operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: network, HandlerTimeout: 5 * time.Second, Document: identityhttp.DocumentConfig{Title: "Native CAPTCHA signin", Version: "1"}}, operations, nil)
		if err != nil {
			t.Fatal("selected CAPTCHA signin router", err)
		}
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		client := server.Client()
		client.Timeout = 5 * time.Second
		invoke := func(captchaToken string) (*http.Response, []byte, passwordhttp.SigninResponse) {
			t.Helper()
			body, err := json.Marshal(map[string]any{"flowID": string(original.PreAuthID), "identifier": string(original.Identifier), "password": " synthetic-password ", "callbackURL": original.CallbackURL, "remember": false, "captchaToken": captchaToken})
			if err != nil {
				t.Fatal("CAPTCHA signin input unavailable")
			}
			defer clear(body)
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/password/signin", bytes.NewReader(body))
			if err != nil {
				t.Fatal("CAPTCHA signin request unavailable")
			}
			request.Host = "identity.test"
			request.Header.Set("Origin", original.Origin)
			request.Header.Set("Content-Type", "application/json")
			request.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: original.Cookie.Token()})
			request.AddCookie(deviceCookies[0])
			response, err := client.Do(request)
			if err != nil {
				t.Fatal("CAPTCHA signin HTTPS exchange failed")
			}
			payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
			closeErr := response.Body.Close()
			if readErr != nil || closeErr != nil || len(payload) > 16384 || response.TLS == nil || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("CAPTCHA signin HTTPS response invalid")
			}
			for _, secret := range []string{"synthetic-password", captchaToken, original.Cookie.Token(), deviceCookies[0].Value} {
				if bytes.Contains(payload, []byte(secret)) {
					t.Fatal("CAPTCHA signin JSON disclosed submitted custody")
				}
			}
			var result passwordhttp.SigninResponse
			if err := json.Unmarshal(payload, &result); err != nil {
				t.Fatal("CAPTCHA signin response is not JSON")
			}
			return response, payload, result
		}
		evidenceCounts := func() [3]int {
			t.Helper()
			var count [3]int
			if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_winners WHERE tenant_id=$1),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_aliases WHERE tenant_id=$1)`, string(original.TenantID), string(original.PreAuthID)).Scan(&count[0], &count[1], &count[2]); err != nil {
				t.Fatal("original CAPTCHA ownership observation", err)
			}
			return count
		}
		before := signinCaptchaEffectCounts(t, ctx, pool)
		denied, _, rejection := invoke("synthetic-invalid-signin-captcha-response")
		if denied.StatusCode != http.StatusServiceUnavailable || rejection.SignedIn || rejection.SessionID != "" || len(denied.Cookies()) != 0 || denied.Header.Get("X-CSRF-Token") != "" || verifications.Load() != 1 || comparisons.Load() != 0 || evidenceCounts() != [3]int{} {
			t.Fatal("invalid selected CAPTCHA delivered authentication or retained evidence")
		}
		afterDenial := signinCaptchaEffectCounts(t, ctx, pool)
		if afterDenial[0] != before[0] || afterDenial[1] != before[1] {
			t.Fatal("invalid selected CAPTCHA persisted a password proof or session")
		}
		signinCaptchaAssertFlow(t, ctx, pool, original, "issued")
		response, payload, result := invoke("synthetic-native-signin-captcha-response")
		if response.StatusCode != http.StatusOK || !result.SignedIn || result.CommitOutcome != "committed" || result.Recovery == nil || result.SessionID == "" || verifications.Load() != 2 || comparisons.Load() == 0 || fallbackReads.Load() != 0 {
			t.Fatal("selected native CAPTCHA signin did not deliver original authentication")
		}
		cookies := response.Cookies()
		if len(cookies) != 1 || cookies[0].Name != "__Host-session" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].MaxAge != 0 || !cookies[0].Expires.IsZero() {
			t.Fatal("CAPTCHA signin delivered a divergent browser-session cookie")
		}
		csrfWire := response.Header.Get("X-CSRF-Token")
		if csrfWire == "" || bytes.Contains(payload, []byte(cookies[0].Value)) || bytes.Contains(payload, []byte(csrfWire)) {
			t.Fatal("CAPTCHA signin credentials missing or disclosed in JSON")
		}
		repository, err := sessionpg.NewRepository(pool, config.Session)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := repository.Get(ctx, original.TenantID, result.SessionID)
		if err != nil || stored.Revoked || stored.FamilyRevoked {
			t.Fatal("CAPTCHA signin session is not current on the primary", err)
		}
		spec, specErr := stored.Session.Bindings()
		token, tokenErr := session.ParseToken(cookies[0].Value)
		digest, digestErr := token.Digest(config.Issuance.LookupKey, string(original.TenantID))
		csrf, csrfErr := session.ParseCSRFToken(csrfWire)
		if specErr != nil || tokenErr != nil || digestErr != nil || csrfErr != nil || spec.Lookup != digest || spec.TenantID != original.TenantID || spec.SessionID != result.SessionID || spec.UserID != signinTestUser || spec.Remember != original.Remember || spec.Authentication.CredentialVersion != 7 || spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || stored.Session.CSRFState().Check(session.CSRFBinding{TenantID: original.TenantID, SessionID: result.SessionID, SessionVersion: spec.Version}, csrf, config.CSRFKey) != nil {
			t.Fatal("CAPTCHA signin delivered credentials for a different primary session")
		}
		signinCaptchaAssertFlow(t, ctx, pool, original, "consumed")
		command, err := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
		if err != nil {
			t.Fatal("CAPTCHA signin command identity invalid")
		}
		assertOriginalFinalized := func() {
			t.Helper()
			var finalized int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.password.signin' AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at`, string(original.TenantID), string(original.PreAuthID), command).Scan(&finalized); err != nil || finalized != 1 || evidenceCounts() != [3]int{1, 1, 1} {
				t.Fatal("HTTP session lost its exact original finalized CAPTCHA use", err)
			}
		}
		assertOriginalFinalized()
		want := afterDenial
		want[0]++
		want[1]++
		want[2] += 2
		if signinCaptchaEffectCounts(t, ctx, pool) != want {
			t.Fatal("CAPTCHA HTTP signin did not commit exactly one native effect set")
		}
		parsed, err := openapi.ParseJSON(ctx, bytes.NewReader(document.JSON()), parse.DefaultLimits())
		if err != nil {
			t.Fatal("CAPTCHA signin wire document invalid", err)
		}
		schema := parsed.Raw()
		for _, key := range []string{"paths", "/v1/password/signin", "post", "responses", "200", "content", "application/json", "schema"} {
			var ok bool
			schema, ok = schema.Lookup(key)
			if !ok {
				t.Fatal("CAPTCHA signin success is undocumented")
			}
		}
		instance, err := parse.JSON(ctx, bytes.NewReader(payload), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		report, err := validate.SchemaInstance(ctx, parsed, schema, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
		if err != nil || !report.Valid() {
			t.Fatal("CAPTCHA signin response violates its wire schema", err)
		}
		committedComparisons, committedVerifications := comparisons.Load(), verifications.Load()
		duplicate, _, replay := invoke("synthetic-native-signin-captcha-response")
		if duplicate.StatusCode == http.StatusOK || replay.SignedIn || replay.SessionID != "" || len(duplicate.Cookies()) != 0 || duplicate.Header.Get("X-CSRF-Token") != "" || comparisons.Load() != committedComparisons || signinCaptchaEffectCounts(t, ctx, pool) != want || evidenceCounts() != [3]int{1, 1, 1} {
			t.Fatal("duplicate CAPTCHA HTTP signin repeated authentication or delivered credentials")
		}
		if calls := verifications.Load() - committedVerifications; calls < 0 || calls > 1 {
			t.Fatal("duplicate CAPTCHA HTTP signin retried its provider")
		}
		signinCaptchaAssertFlow(t, ctx, pool, original, "consumed")
		assertOriginalFinalized()
		q := result.Recovery
		if q.CommandID != result.CommandID || q.TenantID != original.TenantID || q.FlowID != original.PreAuthID || q.ActorID != httpConfig.ActorID || q.ActorKind != original.Caller.Request.Subject.Kind {
			t.Fatal("CAPTCHA HTTP recovery retargeted original custody")
		}
		recovery, err := password.NewSigninRecovery(identity.RecoveryQuery{CommandID: q.CommandID, TenantID: q.TenantID, AnonymousFlowID: string(q.FlowID), ActorID: q.ActorID, ActorKind: q.ActorKind, OperationID: "identity.password.signin"}, q.FlowID)
		if err != nil {
			t.Fatal(err)
		}
		recoveryVerifications, recoveryComparisons, recoveryClockReads := verifications.Load(), comparisons.Load(), captchaClockReads.Load()
		restarted, err := NewSigninServiceWithCaptcha(pool, config, captcha)
		if err != nil {
			t.Fatal(err)
		}
		history, err := restarted.RecoverSignin(ctx, password.SigninRecoveryRequest{Recovery: recovery, Cookie: original.Cookie, Caller: original.Caller, Origin: original.Origin, Network: original.Network, Device: original.Device})
		if err != nil || history.Validate() != nil || history.State != auth.SignInStateAuthenticated || history.SessionID != result.SessionID || history.Recovery != recovery || !history.Issuance.Replayed || history.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || history.Issuance.Session != (session.Session{}) || history.Issuance.Token != (session.Token{}) || history.CSRFToken != (session.CSRFToken{}) || history.Issuance.Cookie.Name != "" {
			t.Fatal("CAPTCHA HTTP restart recovery changed history or redelivered credentials", err)
		}
		if verifications.Load() != recoveryVerifications || comparisons.Load() != recoveryComparisons || captchaClockReads.Load() != recoveryClockReads || signinCaptchaEffectCounts(t, ctx, pool) != want || evidenceCounts() != [3]int{1, 1, 1} {
			t.Fatal("CAPTCHA HTTP recovery repeated provider, password or durable effects")
		}
		signinCaptchaAssertFlow(t, ctx, pool, original, "consumed")
		assertOriginalFinalized()
	})
}

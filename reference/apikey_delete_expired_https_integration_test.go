//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresAPIKeyDeleteExpiredLostAcknowledgementHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		apiKeyDeleteExpiredHTTPS: true, completionCommitFault: true,
	}, true)
}

// Reuse the supported same-database lean bearer graph from the legacy USER
// owner-ban consumer. The browser graph alone issues the two genuine TOTP
// administrators; the lean graph alone issues its original non-MFA importer.
func proveReferenceAPIKeyDeleteExpiredHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, server *reference.Server, client *http.Client, base, origin string, messages <-chan string, policy *referenceAPIKeyDeleteExpiredPolicy) {
	t.Helper()
	if c.HTTPAPIKeyDeleteExpired == nil || c.PasswordSignin == nil || c.PasswordSignin.MFA == nil || c.PasswordSignin.TOTP == nil || c.Session == nil || c.HTTPPreAuth == nil || c.HTTPRate == nil || server == nil || policy == nil || !strings.HasPrefix(base, "https://") {
		t.Fatal("API-key expiry HTTPS requires the selected original password/TOTP administrator graph")
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("selected administrator expiry graph is not ready", ready.Failures)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF, freshActor := referenceAPIKeyExpiryAdministratorCookies(t, ctx, &transport, base, origin, features, workers, messages, "apikey-expiry-https-administrator")
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "apikey-expiry-https-unrelated")
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	readActor := func(cookies []*http.Cookie) identity.UserID {
		t.Helper()
		if len(cookies) != 1 {
			t.Fatal("genuine administrator cookie absent")
		}
		token, err := session.ParseToken(cookies[0].Value)
		if err != nil {
			t.Fatal("genuine administrator cookie unavailable")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("original administrator cookie channel unavailable")
		}
		observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !observed.Authenticated || observed.ValidateAt(time.Now()) != nil {
			t.Fatal("genuine administrator cookie is not currently authenticated")
		}
		binding, err := observed.Session.Bindings()
		factor, factorErr := observed.Session.MFAAuthentication().Bindings()
		if err != nil || factorErr != nil || binding.TenantID != otpTenant || factor.Method != "totp" {
			t.Fatal("administrator cookie did not retain actual password/TOTP authentication")
		}
		return binding.UserID
	}
	actor, other := readActor(actorCookies), readActor(otherCookies)
	if actor == other || actorCSRF == otherCSRF {
		t.Fatal("expiry HTTPS requires independent genuine actors and stored synchronizers")
	}
	policy.actor.Store(&actor)
	const ownerProfile = "apikey-expiry-https-import-owner"
	ownerHuman := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, ownerProfile)
	if ownerHuman.user == actor || ownerHuman.user == other {
		t.Fatal("historical importer must be distinct from both enrolled administrators")
	}

	// Copy only configuration. Do not select ordinary bearer management or
	// remove MFA on the live browser graph. The admin graph has already applied
	// the complete common histories, including the selected key profiles.
	lean := c
	login := *c.PasswordSignin
	login.Native.Transport, login.Native.CSRFKey, login.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	login.MFA, login.TOTP, login.Recovery, login.OTP = nil, nil, nil, nil
	login.TrustedDevice, login.TrustedDeviceUse = nil, nil
	lean.PasswordSignin = &login
	lean.HTTPAPIKeyDeleteExpired = nil
	selectedKeys := c.HTTPAPIKeyDeleteExpired.Keys
	const expiredID apikey.KeyID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	const retainedID apikey.KeyID = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	lean.APIKey, lean.HTTPAPIKey = &selectedKeys, nil
	lean.MFAEnrollment, lean.HTTPMFAEnrollment, lean.HTTPMFA = nil, nil, nil
	lean.PasswordSignup, lean.PasswordReset = nil, nil
	lean.PasswordVerification, lean.PasswordChange = nil, nil
	lean.HTTPPasswordSignup, lean.HTTPRegistrationVerification, lean.HTTPPasswordSignin = nil, nil, nil
	lean.HTTPPasswordReset, lean.HTTPPasswordVerification, lean.HTTPPasswordChange = nil, nil, nil
	lean.HTTPPreAuth, lean.HTTPSession = nil, nil
	_, leanFeatures := composeReferenceAPIKeyGraph(t, lean, deps, workerConfigs)
	if err := leanFeatures.Initialize(ctx); err != nil {
		t.Fatal("same-database original bearer/import graph is not ready", err)
	}
	keys, err := leanFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	// The native bearer helper reads the original lifetime; this does not mount
	// browser initiation or change the already-composed lean configuration.
	bearerFixture := lean
	bearerFixture.HTTPPreAuth = c.HTTPPreAuth
	caller := referenceAPIKeyBearer(t, ctx, leanFeatures, bearerFixture, origin, ownerHuman.user, ownerProfile+"@example.invalid")
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	status, err := directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: otpTenant, UserID: ownerHuman.user})
	if err != nil || status.User.Status != identity.StatusActive {
		t.Fatal("historical import owner is not currently active", err)
	}
	owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: otpTenant, Kind: apikey.OwnerUser, UserID: ownerHuman.user, Version: status.AuthorityVersion})
	if err != nil {
		t.Fatal(err)
	}
	legacy := selectedKeys.LegacyConfiguration
	if legacy.Validate() != nil || legacy.Spec().ID != "reference-legacy" || legacy.Spec().Algorithm != apikey.AlgorithmLegacySHA256V1 {
		t.Fatal("historical expiry specimens require the actual selected reference legacy profile")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	importRecord := func(id apikey.KeyID, deadline time.Time) apikey.Record {
		t.Helper()
		spec := legacy.Spec()
		record := apikey.Record{
			ID: id, Owner: owner, Version: 3, AuthorityVersion: 2,
			ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision,
			Name: "historical HTTPS cleanup specimen", Status: apikey.KeyActive, Grant: []string{"invoice.read"},
			CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: deadline,
			RootID: id, RootVersion: 2, PreviousID: "01ARZ3NDEKTSV4RRFFQ69G5FAX",
			Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience,
		}
		random, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		digest, err := apikey.NewLegacyDigest(sha256.Sum256([]byte("synthetic-expiry-source-" + string(random))))
		if err != nil {
			t.Fatal(err)
		}
		key, err := identity.NewIdempotencyKey([]byte("reference-expiry-https-import-" + string(id)))
		if err != nil {
			t.Fatal(err)
		}
		result, err := keys.Import(ctx, apikey.ImportRequest{Authentication: caller, IdempotencyKey: key, Record: record, Digest: digest, SourceID: "reference-import-source", SourceVersion: 7, Network: "127.0.0.1"})
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding.RecordID != string(id) || result.Binding.UserID != ownerHuman.user {
			t.Fatal("genuine historical native import did not commit", err)
		}
		return record
	}
	expired := importRecord(expiredID, now.Add(-time.Hour))
	retained := importRecord(retainedID, now.Add(48*time.Hour))
	stored := func(record apikey.Record) []byte {
		t.Helper()
		var wire []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, otpTenant, record.ConfigurationID, string(record.ID)).Scan(&wire); err != nil {
			t.Fatal("expiry HTTPS specimen is not durable", err)
		}
		return wire
	}
	expiredBefore, retainedBefore := stored(expired), stored(retained)
	protectedSnapshot := func() [][32]byte {
		t.Helper()
		tables := [][2]string{
			{"identity_api_keys", "configurations"}, {"identity_api_keys", "keys"},
			{"identity_api_keys", "legacy_imports"}, {"identity_api_keys", "command_effects"},
			{"identity", "identity_command_id_claims"}, {"identity", "commands"}, {"identity", "request_key_mappings"},
			{"audit", "identity_command_bindings"}, {"audit", "records"},
			{"public", "identity_outbox_bindings"}, {"public", "outbox_messages"},
			{c.Session.Native.Execution.Repository.Schema, "sessions"},
		}
		state := make([][32]byte, len(tables))
		for i, table := range tables {
			var wire []byte
			query := `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM ` + pgx.Identifier{table[0], table[1]}.Sanitize() + ` r`
			if err := f.pool.Raw().QueryRow(ctx, query).Scan(&wire); err != nil {
				t.Fatal("cannot observe protected expiry HTTPS state", err)
			}
			state[i] = sha256.Sum256(wire)
			clear(wire)
		}
		return state
	}
	quotaCount := func() int64 {
		t.Helper()
		var count int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.rate_limit_atomic_commands`).Scan(&count); err != nil {
			t.Fatal("expiry HTTPS lacks actual shared native administrator quota", err)
		}
		return count
	}
	var keyRows int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.keys WHERE tenant_id=$1`, otpTenant).Scan(&keyRows); err != nil || keyRows != 2 {
		t.Fatal("expiry HTTPS requires exactly its two actual imported specimens")
	}
	invoke := func(cookies []*http.Cookie, csrf, bearer, key string) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/apikey/delete-expired", strings.NewReader(`{"limit":500}`))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("actual expiry HTTPS request failed", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 4096 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("expiry HTTPS lost bounded credential-free response custody")
		}
		for _, secret := range []string{actorCookies[0].Value, actorCSRF, otherCookies[0].Value, otherCSRF, ownerHuman.cookies[0].Value, ownerHuman.csrf, caller.Bearer.Token()} {
			if secret != "" && bytes.Contains(wire, []byte(secret)) {
				t.Fatal("expiry HTTPS disclosed original credential custody")
			}
		}
		for _, cookie := range cookies {
			if bytes.Contains(wire, []byte(cookie.Value)) {
				t.Fatal("expiry HTTPS disclosed its supplied original cookie")
			}
		}
		if csrf != "" && bytes.Contains(wire, []byte(csrf)) {
			t.Fatal("expiry HTTPS disclosed its supplied stored synchronizer")
		}
		if response.StatusCode != http.StatusOK {
			var failure map[string]json.RawMessage
			if json.Unmarshal(wire, &failure) != nil || len(failure) != 1 || failure["error"] == nil {
				t.Fatal("denied expiry HTTPS disclosed partial result or key metadata")
			}
		}
		return response.StatusCode, wire
	}
	before, quota := protectedSnapshot(), quotaCount()
	for _, attempt := range []struct {
		name, csrf, bearer, key string
		cookies                 []*http.Cookie
		status                  int
	}{
		{"wrong stored synchronizer", otherCSRF, "", "reference-expiry-https-wrong-csrf", actorCookies, http.StatusForbidden},
		{"unrelated genuine TOTP actor", otherCSRF, "", "reference-expiry-https-unrelated", otherCookies, http.StatusForbidden},
		{"ordinary cookie is not administrator MFA", ownerHuman.csrf, "", "reference-expiry-https-non-mfa", ownerHuman.cookies, http.StatusForbidden},
		{"native bearer cannot replace browser cookie", "", caller.Bearer.Token(), "reference-expiry-https-bearer", nil, http.StatusBadRequest},
	} {
		status, _ := invoke(attempt.cookies, attempt.csrf, attempt.bearer, attempt.key)
		if status != attempt.status || quotaCount() != quota || !reflect.DeepEqual(protectedSnapshot(), before) {
			t.Fatal(attempt.name, "changed quota or protected state", status)
		}
	}
	const originalKey = "reference-expiry-https-original-page"
	lostAcknowledgement := f.completionFault != nil && f.completionFault.apiKeyExpiry
	if lostAcknowledgement {
		f.completionFault.armed.Store(true)
	}
	statusCode, success := invoke(actorCookies, actorCSRF, "", originalKey)
	expectedQuota := quota + 1
	if lostAcknowledgement {
		f.completionFault.armed.Store(false)
		if statusCode != http.StatusServiceUnavailable || !f.completionFault.hit.Load() || quotaCount() != expectedQuota {
			t.Fatal("lost real COMMIT acknowledgement did not withhold the original expiry result", statusCode)
		}
		// The retained fault closes only after PostgreSQL's COMMIT response.
		// Recovery must observe that exact committed page, not execute another.
		committed := protectedSnapshot()
		statusCode, success = invoke(actorCookies, actorCSRF, "", originalKey)
		expectedQuota++
		if !reflect.DeepEqual(protectedSnapshot(), committed) {
			t.Fatal("same-cookie lost-ack retry repeated protected expiry effects")
		}
	}
	var response struct {
		Deleted    uint32 `json:"deleted"`
		NextCursor string `json:"nextCursor"`
	}
	var fields map[string]json.RawMessage
	if statusCode != http.StatusOK || json.Unmarshal(success, &response) != nil || json.Unmarshal(success, &fields) != nil || response.Deleted != 1 || response.NextCursor != "" || len(fields) != 1 || fields["deleted"] == nil || quotaCount() != expectedQuota {
		t.Fatal("genuine administrator expiry HTTPS did not return its exact admitted count", statusCode)
	}
	if !lostAcknowledgement {
		after := protectedSnapshot()
		statusCode, replay := invoke(actorCookies, actorCSRF, "", originalKey)
		if statusCode != http.StatusOK || !bytes.Equal(replay, success) || quotaCount() != quota+2 || !reflect.DeepEqual(protectedSnapshot(), after) {
			t.Fatal("same-key expiry HTTPS replay changed the original result or repeated protected effects", statusCode)
		}
		freshCookies, freshCSRF := freshActor()
		if readActor(freshCookies) != actor || freshCookies[0].Value == actorCookies[0].Value || freshCSRF == actorCSRF {
			t.Fatal("fresh expiry retry requires the same genuine actor with a new original cookie and stored synchronizer")
		}
		// The legitimate second sign-in has its own effects. Only the subsequent
		// same-key cleanup retry must preserve this new baseline exactly.
		afterFreshSignin, freshQuota := protectedSnapshot(), quotaCount()
		statusCode, freshReplay := invoke(freshCookies, freshCSRF, "", originalKey)
		if statusCode != http.StatusOK || !bytes.Equal(freshReplay, success) || quotaCount() != freshQuota+1 || !reflect.DeepEqual(protectedSnapshot(), afterFreshSignin) {
			t.Fatal("same-key fresh-cookie retry changed the original count or repeated protected cleanup effects", statusCode)
		}
	}
	if !bytes.Equal(stored(retained), retainedBefore) || bytes.Equal(stored(expired), expiredBefore) {
		t.Fatal("expiry HTTPS changed its unexpired control or left the expired key unchanged")
	}
	var terminal struct {
		Status                                 apikey.KeyStatus
		Version, AuthorityVersion, RootVersion uint64
		PreviousID                             apikey.KeyID
		Owner                                  struct{ UserID identity.UserID }
		Grant                                  []string
	}
	if json.Unmarshal(stored(expired), &terminal) != nil || terminal.Status != apikey.KeyRevoked || terminal.Version != expired.Version+1 || terminal.AuthorityVersion != expired.AuthorityVersion+1 || terminal.RootVersion != expired.RootVersion+1 || terminal.PreviousID != expired.PreviousID || terminal.Owner.UserID != ownerHuman.user || len(terminal.Grant) != 0 {
		t.Fatal("expiry HTTPS did not retain its original deny-all tombstone and owner lineage")
	}
	var commands, effects, audits, events int64
	query := `WITH expiry AS (
		SELECT command_id, translate(rtrim(encode(command_id,'base64'),'='),'+/','-_') AS effect_id
		FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.apikey.delete-expired' AND state='committed'
	) SELECT
		(SELECT count(*) FROM expiry),
		(SELECT count(*) FROM identity_api_keys.command_effects e JOIN expiry c ON c.effect_id=e.command_id WHERE e.tenant_id=$1),
		(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id JOIN expiry c ON c.command_id=b.command_id WHERE r.outcome=$2),
		(SELECT count(*) FROM public.identity_outbox_bindings b JOIN expiry c ON c.command_id=b.command_id)`
	if err := f.pool.Raw().QueryRow(ctx, query, otpTenant, int64(audit.OutcomeSucceeded)).Scan(&commands, &effects, &audits, &events); err != nil || commands != 1 || effects != 1 || audits != 1 || events != 1 {
		t.Fatal("expiry HTTPS lost its one native command, effect, protected audit or lifecycle event", err)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.keys WHERE tenant_id=$1`, otpTenant).Scan(&keyRows); err != nil || keyRows != 2 {
		t.Fatal("expiry HTTPS physically removed credential history")
	}
}

func referenceAPIKeyExpiryAdministratorCookies(t *testing.T, ctx context.Context, client *http.Client, base, origin string, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, profile string) ([]*http.Cookie, string, func() ([]*http.Cookie, string)) {
	t.Helper()
	post := func(path string, value any, cookies []*http.Cookie, variant string) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if variant != "" {
			request.Header.Set("X-MFA-Variant", variant)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("genuine expiry administrator sign-in transport unavailable", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 16384 || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("genuine expiry administrator sign-in response unavailable", response.StatusCode)
		}
		return response, body
	}
	var originalSession string
	complete := func(challenge referenceAdminSigninContinuation) ([]*http.Cookie, string) {
		t.Helper()
		response, body := post("/v1/mfa/totp-verify", map[string]any{
			"commandID": challenge.CommandID, "preAuthID": challenge.PreAuthID, "challengeID": challenge.ChallengeID,
			"factorID": challenge.FactorID, "token": challenge.Token, "code": challenge.Code,
			"callbackURL": origin + "/reset", "trustDevice": false,
		}, challenge.FlowCookies, "password")
		defer clear(body)
		var result mfahttp.TOTPVerifyResponse
		if json.Unmarshal(body, &result) != nil || !result.SignedIn || result.CommitOutcome != "committed" || result.CommandID != identity.CommandID(challenge.CommandID) || result.SessionID == "" || len(response.Cookies()) != 1 || response.Header.Get("X-CSRF-Token") == "" {
			t.Fatal("genuine expiry administrator password/TOTP completion unavailable")
		}
		if originalSession == "" {
			originalSession = result.SessionID
		} else if result.SessionID == originalSession {
			t.Fatal("fresh expiry administrator signin reused the original session")
		}
		return response.Cookies(), response.Header.Get("X-CSRF-Token")
	}
	var original referenceAdminSigninContinuation
	// The retained helper consumes the previous valid step for enrollment and
	// supplies current/next original codes. Native skew and replay checks remain
	// unchanged; no secret or credential is read back from storage.
	referenceAdminThroughMFAWithStepUp(t, ctx, client, base, origin, features, workers, messages, profile, "synthetic-registration-password", nil, func(challenge referenceAdminSigninContinuation) {
		original = challenge
	}, true)
	if original.Code == "" || original.NextCode == "" {
		t.Fatal("retained administrator helper did not supply two genuine sign-in observations")
	}
	cookies, csrf := complete(original)
	fresh := func() ([]*http.Cookie, string) {
		t.Helper()
		if original.NextCode == "" {
			t.Fatal("fresh expiry administrator sign-in is single-use")
		}
		response, body := post("/v1/session/preauth-issue", map[string]string{"method": "password"}, nil, "")
		var flow sessionhttp.PreAuthResponse
		decodeErr := json.Unmarshal(body, &flow)
		clear(body)
		if decodeErr != nil || !flow.Issued || flow.CommitOutcome != "committed" {
			t.Fatal("fresh expiry administrator original flow unavailable")
		}
		flowCookies := response.Cookies()
		response, body = post("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": profile + "@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, flowCookies, "")
		var primary passwordhttp.SigninResponse
		decodeErr = json.Unmarshal(body, &primary)
		clear(body)
		if decodeErr != nil || !primary.ChallengeRequired || primary.SignedIn || primary.ChallengeID == "" || len(response.Cookies()) != 0 || response.Header.Get("X-MFA-Token") == "" || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("fresh expiry administrator password signin did not retain MFA")
		}
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		challenge := referenceAdminSigninContinuation{
			CommandID: string(command), PreAuthID: string(flow.FlowID), ChallengeID: string(primary.ChallengeID),
			FactorID: original.FactorID, Token: response.Header.Get("X-MFA-Token"), Code: original.NextCode, FlowCookies: flowCookies,
		}
		original.NextCode = ""
		return complete(challenge)
	}
	return cookies, csrf, fresh
}

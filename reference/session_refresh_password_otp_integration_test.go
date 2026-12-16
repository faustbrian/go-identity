//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresPasswordOTPSessionRefreshHTTPS(t *testing.T) {
	for _, test := range []struct {
		name                 string
		selected, persistent bool
	}{
		{name: "selected", selected: true},
		{name: "selected-persistent", selected: true, persistent: true},
		{name: "default-denied"},
	} {
		t.Run(test.name, func(t *testing.T) {
			witness := &referencePasswordOTPRefreshWitness{selected: test.selected, persistent: test.persistent}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaOTPEnrollment: true, passwordOTPRefresh: witness,
			}, true)
			if !witness.completed {
				t.Fatal("refresh never consumed the genuine completed password/OTP browser")
			}
		})
	}
}

type referencePasswordOTPRefreshWitness struct{ selected, persistent, completed bool }
type referencePasswordOTPRefreshContextKey struct{}

func (w *referencePasswordOTPRefreshWitness) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin string,
	completion identity.CommandID, preauth identity.PreAuthTransactionID, continuation identity.CommandID, original session.GetResult, cookies []*http.Cookie, proof string,
) {
	t.Helper()
	c := f.config
	reader, err := features.Sessions()
	if err != nil || !original.Authenticated || len(cookies) != 1 || proof == "" || c.HTTPSession == nil || c.HTTPSession.Refresh == nil {
		t.Fatal("password/OTP refresh requires original completion custody and the matching reader")
	}
	before, err := original.Session.Bindings()
	mfaBefore, mfaErr := original.Session.MFAAuthentication().Bindings()
	csrfBefore, csrfErr := original.Session.CSRFState().Bindings()
	authorityBefore, authorityErr := before.Authority.Bindings()
	remember, rememberErr := before.Remember.Bindings()
	lifetime, lifeErr := original.Session.Lifetime(before.LastActivityAt)
	choice := session.BrowserSession
	if w.persistent {
		choice = session.PersistentSession
	}
	expectedRemember, expectedErr := session.ResolveRememberPolicy(choice, c.HTTPPreAuth.Lifetime)
	if err != nil || mfaErr != nil || csrfErr != nil || authorityErr != nil || rememberErr != nil || lifeErr != nil ||
		before.Authentication.Kind != session.AuthenticationVerified || before.Authentication.Proof.Method != "password" ||
		before.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || before.Authentication.Proof.Assurance != auth.AssuranceSingleFactor ||
		mfaBefore.Method != "otp" || mfaBefore.CommandID != completion || mfaBefore.ContinuationID != continuation ||
		mfaBefore.PrimaryCommandID != identity.CommandID(before.Authentication.Proof.ID) || mfaBefore.Remember != remember ||
		expectedErr != nil || before.Remember != expectedRemember || !lifetime.AbsoluteExpiresAt.Equal(before.IssuedAt.Add(expectedRemember.AbsoluteTTL())) || !authorityBefore.Factor.Present ||
		authorityBefore.Factor.Binding.Version != mfaBefore.FactorAuthorityVersion || authorityBefore.Organization.Present || authorityBefore.Passkey.Present ||
		csrfBefore.Binding != (session.CSRFBinding{TenantID: before.TenantID, SessionID: before.SessionID, SessionVersion: before.Version}) {
		t.Fatal("original HTTPS completion lost exact password, OTP factor, continuation or remember provenance")
	}
	originalCSRF, err := session.ParseCSRFToken(proof)
	if err != nil || original.Session.CSRFState().Check(csrfBefore.Binding, originalCSRF, c.HTTPSession.Refresh.CSRFKey) != nil {
		t.Fatal("original OTP synchronizer does not bind its actual session version")
	}
	factorSnapshot := func() string {
		t.Helper()
		var snapshot string
		err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(f),to_jsonb(a),to_jsonb(c))::text
FROM identity_mfa.otp_factors f JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
JOIN identity_mfa.continuations c USING(tenant_id,user_id)
WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3 AND c.continuation_id=$4 AND c.source_preauth_id=$5 AND f.state=2`,
			string(before.TenantID), string(before.UserID), mfaBefore.FactorID, string(continuation), string(preauth)).Scan(&snapshot)
		if err != nil {
			t.Fatal("original confirmed OTP factor and finalized continuation snapshot unavailable")
		}
		return snapshot
	}
	factorBefore := factorSnapshot()
	native := func(cookie *http.Cookie) session.GetResult {
		t.Helper()
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			t.Fatal("invalid original OTP browser token")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("invalid original OTP browser credential")
		}
		current, err := reader.Get(ctx, session.GetRequest{TenantID: before.TenantID, Credential: credential})
		if err != nil || !current.Authenticated {
			t.Fatal("expected active OTP browser no longer authenticates")
		}
		return current
	}
	call := func(method, path, csrf string, selected []*http.Cookie, body []byte, result any) *http.Response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("construct original OTP browser request")
		}
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range selected {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("original OTP browser HTTPS request failed")
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || readErr != nil || closeErr != nil || len(payload) > 16384 ||
			response.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(payload, result) != nil {
			t.Fatal("OTP browser response lost verified HTTPS, bounds, cleanup or safe JSON")
		}
		for _, group := range [][]*http.Cookie{selected, response.Cookies()} {
			for _, cookie := range group {
				if cookie.Value != "" && bytes.Contains(payload, []byte(cookie.Value)) {
					t.Fatal("OTP browser response disclosed cookie custody")
				}
			}
		}
		if csrf != "" && bytes.Contains(payload, []byte(csrf)) {
			t.Fatal("OTP browser response disclosed synchronizer custody")
		}
		return response
	}
	read := func(selected []*http.Cookie) sessionhttp.GetResponse {
		t.Helper()
		var result sessionhttp.GetResponse
		response := call(http.MethodGet, "/v1/session/get", "", selected, nil, &result)
		if response.StatusCode != http.StatusOK || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("ordinary OTP browser read failed or delivered credentials")
		}
		if !result.Authenticated && (result.Principal != nil || result.Session != nil || response.Header.Get("X-Session-Version") != "") {
			t.Fatal("retired OTP browser disclosed authenticated metadata")
		}
		return result
	}
	refresh := func(selected []*http.Cookie, csrf string, version uint64) (*http.Response, sessionhttp.RefreshResponse) {
		t.Helper()
		body, err := json.Marshal(map[string]uint64{"expectedVersion": version})
		if err != nil {
			t.Fatal(err)
		}
		var result sessionhttp.RefreshResponse
		response := call(http.MethodPost, "/v1/session/refresh", csrf, selected, body, &result)
		return response, result
	}
	noDelivery := func(response *http.Response, result sessionhttp.RefreshResponse) {
		t.Helper()
		if result.Version != 0 || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("noncommitted OTP refresh delivered successor authority")
		}
	}
	assertPersistence := func(cookie *http.Cookie) {
		t.Helper()
		if !w.persistent {
			if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
				t.Fatal("browser OTP cookie gained persistence")
			}
			return
		}
		if cookie.MaxAge <= 0 || cookie.MaxAge > int(expectedRemember.AbsoluteTTL()/time.Second) || cookie.Expires.IsZero() || !cookie.Expires.After(time.Now()) || cookie.Expires.After(lifetime.AbsoluteExpiresAt) || lifetime.AbsoluteExpiresAt.Sub(cookie.Expires) >= 2*time.Second {
			t.Fatal("persistent OTP cookie lost persistence or exceeded its original absolute cap")
		}
	}
	initial := read(cookies)
	if !initial.Authenticated || initial.Session == nil || initial.Session.ID != before.SessionID || initial.NeedsRefresh || initial.RefreshEligibleAt == nil ||
		!initial.RefreshEligibleAt.Equal(before.LastActivityAt.Add(remember.RefreshAfter)) || !initial.Session.AbsoluteExpiresAt.Equal(lifetime.AbsoluteExpiresAt) {
		t.Fatal("original OTP browser lost its native refresh deadline or browser persistence")
	}
	assertPersistence(cookies[0])
	response, early := refresh(cookies, proof, before.Version)
	if response.StatusCode != http.StatusConflict || early.Error != "refresh_deferred" || early.CommitOutcome != "none" || early.CommandID != "" {
		t.Fatal("fresh OTP browser bypassed native refresh eligibility")
	}
	noDelivery(response, early)
	// Honor the original one-minute native refresh deadline; no persisted time,
	// proof or authority is rewritten to make the browser eligible.
	timer := time.NewTimer(max(0, time.Until(*initial.RefreshEligibleAt)) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("original OTP refresh eligibility exceeded the journey budget")
	}
	if eligible := read(cookies); !eligible.Authenticated || !eligible.NeedsRefresh || !reflect.DeepEqual(native(cookies[0]).Session, original.Session) || factorSnapshot() != factorBefore {
		t.Fatal("ordinary reads changed original OTP custody or missed actual eligibility")
	}
	refreshStarted := time.Now()
	response, refreshed := refresh(cookies, proof, before.Version)
	if !w.selected {
		if response.StatusCode != http.StatusServiceUnavailable || refreshed.Error != "unavailable" || refreshed.CommitOutcome == "committed" ||
			!reflect.DeepEqual(native(cookies[0]).Session, original.Session) || factorSnapshot() != factorBefore {
			t.Fatal("default refresh admitted or changed the original completed OTP browser")
		}
		noDelivery(response, refreshed)
		w.completed = true
		return
	}
	if response.StatusCode != http.StatusOK || refreshed.Error != "" || refreshed.CommitOutcome != "committed" || refreshed.CommandID == "" || refreshed.Version != before.Version+1 ||
		len(response.Cookies()) != 2 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("selected original password/OTP HTTP refresh did not commit exactly one successor", response.StatusCode, refreshed.Error, refreshed.CommitOutcome)
	}
	sessionScope, _ := c.Session.Native.Cookie.DeletionAttributes()
	csrfScope, _ := c.HTTPSession.Refresh.CSRFCookie.DeletionAttributes()
	var nextCookie, nextCSRF *http.Cookie
	for _, cookie := range response.Cookies() {
		var expected http.Cookie
		switch cookie.Name {
		case sessionScope.Name:
			nextCookie, expected = cookie, sessionScope
		case csrfScope.Name:
			nextCSRF, expected = cookie, csrfScope
		default:
			t.Fatal("OTP refresh issued an unrelated cookie")
		}
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.HttpOnly != expected.HttpOnly || cookie.SameSite != expected.SameSite || cookie.Partitioned {
			t.Fatal("OTP refresh weakened host-cookie scope")
		}
		assertPersistence(cookie)
		if w.persistent {
			remainingSeconds := int(lifetime.AbsoluteExpiresAt.Sub(refreshStarted) / time.Second)
			if cookie.MaxAge >= cookies[0].MaxAge || cookie.MaxAge > remainingSeconds {
				t.Fatal("persistent OTP refresh renewed the original cookie lifetime")
			}
		}
	}
	if nextCookie == nil || nextCSRF == nil || nextCookie.Value == cookies[0].Value || nextCSRF.Value == "" || nextCSRF.Value == proof {
		t.Fatal("OTP refresh did not replace both original browser credentials")
	}
	successor := native(nextCookie).Session
	after, err := successor.Bindings()
	mfaAfter, mfaErr := successor.MFAAuthentication().Bindings()
	csrfAfter, csrfErr := successor.CSRFState().Bindings()
	authorityAfter, authorityErr := after.Authority.Bindings()
	afterLife, lifeErr := successor.Lifetime(after.LastActivityAt)
	wantAuthority := authorityBefore
	wantAuthority.Session.Version++
	if err != nil || mfaErr != nil || csrfErr != nil || authorityErr != nil || lifeErr != nil || mfaAfter != mfaBefore ||
		after.Authentication != before.Authentication || after.Remember != before.Remember || authorityAfter != wantAuthority ||
		after.SessionID != before.SessionID || after.FamilyID != before.FamilyID || after.FamilyVersion != before.FamilyVersion ||
		after.TenantID != before.TenantID || after.UserID != before.UserID || after.Audience != before.Audience || after.Version != before.Version+1 ||
		!after.IssuedAt.Equal(before.IssuedAt) || !after.LastActivityAt.After(before.LastActivityAt) || !afterLife.AbsoluteExpiresAt.Equal(lifetime.AbsoluteExpiresAt) || factorSnapshot() != factorBefore {
		t.Fatal("OTP successor changed original authentication, enrolled factor, authority, remember or lifetime")
	}
	nextProof, err := session.ParseCSRFToken(nextCSRF.Value)
	if err != nil || successor.CSRFState().Check(csrfAfter.Binding, nextProof, c.HTTPSession.Refresh.CSRFKey) != nil ||
		csrfAfter.Binding != (session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}) || csrfAfter.Digest == csrfBefore.Digest || csrfAfter.KeyVersion != csrfBefore.KeyVersion {
		t.Fatal("OTP successor lost its new exact-version synchronizer")
	}
	if read(cookies).Authenticated {
		t.Fatal("retired original OTP cookie still authenticates")
	}
	nextCookies := []*http.Cookie{nextCookie, nextCSRF}
	if current := read(nextCookies); !current.Authenticated || current.Session == nil || current.Session.ID != before.SessionID || current.NeedsRefresh || !reflect.DeepEqual(current.Principal, initial.Principal) || !current.Session.AbsoluteExpiresAt.Equal(initial.Session.AbsoluteExpiresAt) || !current.Session.IssuedAt.Equal(initial.Session.IssuedAt) {
		t.Fatal("current OTP successor is not usable through the actual HTTPS reader")
	}
	response, denied := refresh(cookies, proof, before.Version)
	if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" || denied.CommitOutcome != "none" || denied.CommandID != "" {
		t.Fatal("retired original OTP cookie retained refresh authority")
	}
	noDelivery(response, denied)
	response, denied = refresh(nextCookies, proof, after.Version)
	if response.StatusCode != http.StatusForbidden || denied.Error != "origin_or_csrf_denied" || denied.CommitOutcome != "none" || denied.CommandID != "" {
		t.Fatal("original OTP synchronizer retained successor authority")
	}
	noDelivery(response, denied)

	// The HTTP route deliberately accepts no request key. Use its returned
	// command identity only with the native metadata-only recovery operation.
	execution := c.Session.Native.Execution
	execution.Coordinator.FinalAuthentication = nil
	validation := c.Session.Native.Validation
	validation.Clock = execution.Clock
	profile := c.PasswordSignin.Native.Profile
	restartedReader, err := sessionpg.NewSelectedSessionService(f.pool, sessionpg.SelectedSessionServiceConfig{
		Repository: execution.Repository, Validation: validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{
			SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile}, MFAPassword: &profile,
		},
	})
	if err != nil {
		t.Fatal("compose matching native OTP receipt reader")
	}
	executor, err := sessionpg.NewPasswordOTPRotationExecutor(f.pool, sessionpg.RotationExecutorConfig{Execution: execution, Sessions: restartedReader})
	if err != nil {
		t.Fatal("compose native OTP receipt recovery")
	}
	query := identity.RecoveryQuery{CommandID: refreshed.CommandID, TenantID: before.TenantID, UserID: before.UserID, ActorID: identity.ActorID(before.UserID), ActorKind: authorization.SubjectUser, OperationID: session.RotateOperation().OperationID, RecordID: before.SessionID}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(execution.PolicyVersion), CorrelationID: "reference-original-otp-refresh-recovery", Request: authorization.Request{
		Tenant: authorization.TenantID(before.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(before.UserID)},
		Action: authorization.Action(query.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(before.UserID)},
	}}
	commandBytes, err := base64.RawURLEncoding.Strict().DecodeString(string(refreshed.CommandID))
	if err != nil {
		t.Fatal("refresh returned invalid command metadata")
	}
	schema := pgx.Identifier{execution.Repository.Schema}.Sanitize()
	effects := func() [5]int {
		t.Helper()
		var counts [5]int
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM `+schema+`.session_rotations WHERE tenant_id=$1),
 (SELECT count(*) FROM `+schema+`.retired_tokens WHERE tenant_id=$1),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$1 AND command_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE tenant_id=$1 AND command_id=$2),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.session.refresh')`, string(before.TenantID), commandBytes).
			Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4])
		if err != nil {
			t.Fatal("observe original OTP rotation effects")
		}
		return counts
	}
	var historical identity.CommandResult
	for i := range 2 {
		recovered, err := executor.RecoverRotationCommand(ctx, query, caller)
		if err != nil || recovered.Validate() != nil || recovered.Binding.CommandID != refreshed.CommandID || recovered.Binding.RecordID != before.SessionID || recovered.Outcome != identity.CommitOutcomeCommitted ||
			recovered.Feature == nil || recovered.Feature.BeforeVersion != before.Version || recovered.Feature.AfterVersion != after.Version ||
			(i > 0 && !reflect.DeepEqual(recovered, historical)) || !reflect.DeepEqual(native(nextCookie).Session, successor) || factorSnapshot() != factorBefore || effects() != ([5]int{1, 1, 1, 1, 1}) {
			t.Fatal("same-command OTP recovery changed the sole successor or historical metadata")
		}
		wire, err := json.Marshal(recovered)
		if err != nil || bytes.Contains(wire, []byte(cookies[0].Value)) || bytes.Contains(wire, []byte(nextCookie.Value)) || bytes.Contains(wire, []byte(proof)) || bytes.Contains(wire, []byte(nextCSRF.Value)) {
			t.Fatal("native OTP recovery disclosed browser secrets instead of metadata")
		}
		historical = recovered
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if failed, err := executor.RecoverRotationCommand(cancelled, query, caller); err == nil || failed.Binding.CommandID != "" || failed.Feature != nil || effects() != ([5]int{1, 1, 1, 1, 1}) {
		t.Fatal("cancelled native OTP receipt observation disclosed or changed historical state")
	}
	var signedOut sessionhttp.SignOutResponse
	response = call(http.MethodPost, "/v1/session/signout", nextCSRF.Value, nextCookies, []byte("{}"), &signedOut)
	if response.StatusCode != http.StatusOK || !signedOut.SignedOut || signedOut.CommitOutcome != "committed" {
		t.Fatal("OTP successor could not sign out with its current synchronizer")
	}
	cleared := make(map[string]bool, 2)
	for _, cookie := range response.Cookies() {
		if cookie.Value != "" || cookie.MaxAge >= 0 || !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" || cleared[cookie.Name] {
			t.Fatal("OTP signout did not clear the exact host-cookie scopes")
		}
		cleared[cookie.Name] = true
	}
	if len(cleared) != 2 || !cleared[sessionScope.Name] || !cleared[csrfScope.Name] || read(nextCookies).Authenticated {
		t.Fatal("OTP signout retained cookie custody or authenticated authority")
	}
	response, denied = refresh(nextCookies, nextCSRF.Value, after.Version)
	if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" || denied.CommitOutcome != "none" || denied.CommandID != "" {
		t.Fatal("signed-out OTP successor retained refresh authority")
	}
	noDelivery(response, denied)
	w.completed = true
}

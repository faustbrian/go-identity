//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/jackc/pgx/v5"
)

type referenceEmailOTPResetFixture struct {
	screens       *atomic.Int32
	proven        bool
	sessionSchema string
	otpSchema     string
	wrongCodeOnly bool
	// pendingSecurityKey seeds a live pending security key before the request.
	pendingSecurityKey bool
	// pendingSecurityKeyAtCompletion lets a security key go pending after the
	// code is delivered and before the reset completes.
	pendingSecurityKeyAtCompletion bool
	// expiredPendingSecurityKey seeds an abandoned security-key enrollment
	// that expired before the request; it can never activate, so the reset
	// completes.
	expiredPendingSecurityKey bool
	// denial selects one W2 denial journey; see email_otp_reset_denials.
	denial string
}

type referenceEmailOTPResetPolicy struct{ base authorization.Service }

func (p referenceEmailOTPResetPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" {
		switch c.Request.Action {
		case "identity.otp.send", "identity.otp.password-reset":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return p.base.Decide(ctx, c)
}

func TestReferencePostgresEmailOTPPasswordResetHTTPS(t *testing.T) {
	p := &referenceEmailOTPResetFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailOTPReset: p}, true)
	if !p.proven {
		t.Fatal("selected actual HTTPS reset journey was not reached")
	}
}

func TestReferencePostgresEmailOTPPasswordResetWrongCodeHTTPS(t *testing.T) {
	p := &referenceEmailOTPResetFixture{wrongCodeOnly: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailOTPReset: p}, true)
	if !p.proven {
		t.Fatal("selected actual HTTPS wrong-code recovery journey was not reached")
	}
}

func (p *referenceEmailOTPResetFixture) configure(t *testing.T, c *reference.StoreConfiguration, base *reference.PasswordResetConfiguration, origin string) {
	t.Helper()
	if base == nil || base.Native.Request == nil || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.OTP == nil || c.Session == nil || c.Delivery == nil {
		t.Fatal("selected reset requires genuine signup/signin graph")
	}
	n := base.Native
	request := *n.Request
	n.Request = &request
	n.Coordinator = c.PasswordSignin.Native.Coordinator
	n.Request.RequestKeys.Policy = c.OTP.RequestKeys.Policy
	n.AuthorizationNamespace = c.OTP.Store.UserPolicyNamespace
	policyConfig := registrationRiskPolicyConfig(3, false)
	policyConfig.HIBP = risk.HIBPPolicy{CacheTTL: time.Hour, Operations: []risk.Action{"identity.otp.password-reset"}}
	policy, err := risk.NewPolicy(policyConfig)
	if err != nil {
		t.Fatal(err)
	}
	n.Screening.Policy = policy
	n.Screening.Collect, p.screens = registrationScreening(t, policy, "identity.otp.password-reset")
	n.CollectReset = nil
	c.PasswordReset = &reference.PasswordResetConfiguration{Native: n}
	ttl := time.Minute
	if p.denial == "expired" {
		ttl = 30 * time.Second // the shortest supported code lifetime
	}
	profile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposePasswordReset, Alphabet: "0123456789", Length: 6, TTL: ttl, ResendInterval: 30 * time.Second, MaximumSends: 3, Attempts: 3, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	checks, err := otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	pre := *c.PasswordSignin.PreAuth
	pre.CallbackURL = ""
	c.EmailOTPReset = &reference.EmailOTPResetConfiguration{MigrationPhase: reference.EmailOTPResetValidate, ConfigurationID: "reference-email-otp-reset-v1", CallbackURL: n.Profile.Callbacks[0], CodePolicy: checks, TemplateID: "email-otp-reset", TemplateVersion: 1, ProviderVersion: c.OTP.ProviderVersion, LocaleChain: []string{"en"}, IdentifierKey: [32]byte{0x75}, AttemptKeyVersion: c.OTP.Signin.CurrentAttemptKeyVersion, PreAuth: pre}
	c.HTTPEmailOTPReset = &reference.HTTPEmailOTPResetConfiguration{ActorID: pre.ActorID, PolicyRevision: 9, Address: c.PasswordSignin.Native.Address}
	p.sessionSchema = pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize()
	p.otpSchema = pgx.Identifier{c.OTP.Store.Schema}.Sanitize()
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{ID: "email-otp-reset", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "{{.code}}", ContentType: "text/plain", RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}}, MaxRenderedBytes: 128})
}

// The same public operator installs compatible expansion in its own command,
// before the ordinary fixture composes the validation/runtime graph. No native
// SQL, migration ledger or separate coordinator is substituted by this fixture.
func (p *referenceEmailOTPResetFixture) expand(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	profile := *c.EmailOTPReset
	profile.MigrationPhase = reference.EmailOTPResetExpand
	c.EmailOTPReset = &profile
	c.HTTPEmailOTPReset = nil
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal("selected expansion graph", err)
	}
	defer func() {
		if err := stores.Close(ctx); err != nil {
			t.Error("selected expansion graph cleanup", err)
		}
	}()
	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity"}
	request := applyRequest(t, ctx, stores, modules)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request.CommandID = command
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-email-otp-reset-expand"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := stores.ReferenceMigrationApply(ctx, request)
	result, err = resumeReferenceMigrationApply(t, ctx, stores, request, result, err)
	if err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("selected native expansion transaction", err, "state", result.Result.State())
	}
}

func (p *referenceEmailOTPResetFixture) prove(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, readSession func([]*http.Cookie) bool, messages <-chan string) {
	t.Helper()
	if !readSession(cookies) {
		t.Fatal("genuine predecessor session not active before reset")
	}
	var activeBefore int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+p.sessionSchema+`.sessions WHERE tenant_id=$1 AND user_id=$2 AND state='active'`, otpTenant, string(user)).Scan(&activeBefore); err != nil || activeBefore < 1 {
		t.Fatal("actual predecessor session storage", err)
	}
	call := func(path string, body any, key string, selected []*http.Cookie, requestOrigin string) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", requestOrigin)
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range selected {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("actual selected HTTP call", err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(payload) > 16384 {
			t.Fatal("selected response bounds/cleanup")
		}
		if path != "/v1/session/preauth-issue" && path != "/v1/password/signin" && (len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "") {
			t.Fatal("reset route issued authentication")
		}
		return response, payload
	}
	issue := func(method string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		input := map[string]any{"method": method}
		if method == "email-reset" {
			input["identifier"] = "registered@example.invalid"
		}
		r, body := call("/v1/session/preauth-issue", input, "", nil, origin)
		var flow sessionhttp.PreAuthResponse
		if r.StatusCode != 200 || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.FlowID == "" {
			t.Fatal("actual purpose-bound browser", r.StatusCode)
		}
		return flow, r.Cookies()
	}
	flow, browser := issue("email-reset")
	login := func(password string) (*http.Response, passwordhttp.SigninResponse) {
		t.Helper()
		fresh, device := issue("password")
		response, payload := call("/v1/password/signin", map[string]any{"flowID": string(fresh.FlowID), "identifier": "registered@example.invalid", "password": password, "callbackURL": origin + "/reset"}, "", device, origin)
		var out passwordhttp.SigninResponse
		if json.Unmarshal(payload, &out) != nil {
			t.Fatal("actual password signin response")
		}
		return response, out
	}
	if p.denial != "" {
		p.proveDenial(t, ctx, f, workers, origin, call, login, readSession, cookies, messages)
		return
	}
	request := map[string]any{"flowID": string(flow.FlowID), "email": "registered@example.invalid"}
	if p.expiredPendingSecurityKey {
		seedReferencePendingSecurityKeys(t, ctx, f, user, 1)
		expireReferencePendingSecurityKeys(t, ctx, f, user, 1)
	}
	if p.pendingSecurityKey {
		// A pending security key is an unconfirmed factor: the reset request is
		// accepted without disclosure, but suppressed before any code is issued.
		seedReferencePendingSecurityKeys(t, ctx, f, user, 1)
		r, body := call("/v1/otp/send", request, "email-reset-pending-key", browser, origin)
		var sent otphttp.SendResponse
		if r.StatusCode != 202 || json.Unmarshal(body, &sent) != nil || !sent.Accepted {
			t.Fatal("suppressed reset request disclosed the pending factor", r.StatusCode, sent.Error)
		}
		processed, err := workers.ProcessDeliveryOne(ctx, 0)
		if err != nil || processed.Claimed {
			t.Fatal("pending security key did not suppress reset delivery", err)
		}
		select {
		case <-messages:
			t.Fatal("pending security key let a reset code through")
		default:
		}
		// The suppressed reset keeps one never-delivered decoy, as a real
		// reset keeps its challenge, and no real challenge.
		var challenges, decoys int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT decoy),count(*) FILTER (WHERE decoy) FROM `+p.otpSchema+`.challenges WHERE tenant_id=$1`, otpTenant).Scan(&challenges, &decoys); err != nil || challenges != 0 || decoys != 1 {
			t.Fatal("pending security key let the reset issue a challenge or kept no decoy", err, challenges, decoys)
		}
		p.proven = true
		return
	}
	r, _ := call("/v1/otp/send", request, "email-reset-original", browser, "https://foreign.example.invalid")
	if r.StatusCode != 403 {
		t.Fatal("foreign initiating Origin admitted", r.StatusCode)
	}
	var withoutDevice []*http.Cookie
	for _, cookie := range browser {
		if cookie.Name != "__Host-identity_device" {
			withoutDevice = append(withoutDevice, cookie)
		}
	}
	r, _ = call("/v1/otp/send", request, "email-reset-original", withoutDevice, origin)
	if r.StatusCode != 400 {
		t.Fatal("missing signed device admitted Send", r.StatusCode)
	}
	r, first := call("/v1/otp/send", request, "email-reset-original", browser, origin)
	var sent otphttp.SendResponse
	if r.StatusCode != 202 || json.Unmarshal(first, &sent) != nil || !sent.Accepted || sent.CommandID == "" || sent.CommitOutcome != "committed" {
		t.Fatal("actual selected native request", r.StatusCode, sent.Error)
	}
	r, repeated := call("/v1/otp/send", request, "email-reset-original", browser, origin)
	if r.StatusCode != 202 || !bytes.Equal(first, repeated) {
		t.Fatal("original request replay changed response")
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("actual encrypted reset delivery", err)
	}
	var code string
	select {
	case code = <-messages:
	case <-ctx.Done():
		t.Fatal("actual reset delivery absent")
	}
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Fatal("wrong selected delivery profile")
	}
	// A fresh send inside the resend interval is a definite 429 with the
	// remaining wait, for a registered and for an absent address alike: the
	// family is keyed on the address and a reset without an account charges
	// it too. The bodies are identical, the same-key retry is the same
	// refusal, and the registered address's delivered code stays current.
	freshFlow := func(identifier string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		r, body := call("/v1/session/preauth-issue", map[string]any{"method": "email-reset", "identifier": identifier}, "", nil, origin)
		var flow sessionhttp.PreAuthResponse
		if r.StatusCode != 200 || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.FlowID == "" {
			t.Fatal("actual purpose-bound browser", r.StatusCode)
		}
		return flow, r.Cookies()
	}
	resend := func(identifier, key string) (int, []byte) {
		t.Helper()
		flow, browser := freshFlow(identifier)
		body := map[string]any{"flowID": string(flow.FlowID), "email": identifier}
		r, first := call("/v1/otp/send", body, key, browser, origin)
		retry, err := strconv.Atoi(r.Header.Get("Retry-After"))
		if r.StatusCode == http.StatusTooManyRequests && (err != nil || retry < 1 || retry > 30) {
			t.Fatal("reset 429 without a bounded Retry-After", identifier, r.Header.Get("Retry-After"))
		}
		if again, replay := call("/v1/otp/send", body, key, browser, origin); again.StatusCode != r.StatusCode || !bytes.Equal(replay, first) {
			t.Fatal("same-key reset retry changed its answer", identifier, r.StatusCode, again.StatusCode)
		}
		return r.StatusCode, first
	}
	if status, _ := resend("absent@example.invalid", "email-reset-absent-first"); status != http.StatusAccepted {
		t.Fatal("first reset for an absent address not accepted", status)
	}
	registeredStatus, registeredBody := resend("registered@example.invalid", "email-reset-registered-resend")
	absentStatus, absentBody := resend("absent@example.invalid", "email-reset-absent-resend")
	// Each request has its own command ID; apart from it the bodies are
	// byte-identical.
	withoutCommand := func(body []byte) []byte {
		t.Helper()
		var out map[string]any
		if json.Unmarshal(body, &out) != nil || len(out["commandID"].(string)) != 22 {
			t.Fatal("reset 429 body without its command", string(body))
		}
		delete(out, "commandID")
		wire, _ := json.Marshal(out)
		return wire
	}
	if registeredStatus != http.StatusTooManyRequests || absentStatus != http.StatusTooManyRequests || !bytes.Equal(withoutCommand(registeredBody), withoutCommand(absentBody)) || len(registeredBody) != len(absentBody) {
		t.Fatal("reset resend inside the interval depends on the account", registeredStatus, absentStatus, string(registeredBody), string(absentBody))
	}
	// The reset owner exposes the committed-replay probe: once new keys spend
	// the destination budget, the original browser's same-key replay still
	// returns its stored receipt and issues nothing. Start from fresh
	// test-owned budget so earlier graph deliveries cannot spend the IP bucket.
	challenges := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM otp_store.challenges`).Scan(&n); err != nil {
			t.Fatal("OTP challenges unavailable", err)
		}
		return n
	}
	issued := challenges()
	if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
		t.Fatal("reset test-owned delivery budget", err)
	}
	for i := range 6 {
		if r, _ := call("/v1/otp/send", request, "email-reset-spend-"+strconv.Itoa(i), browser, origin); r.StatusCode != http.StatusTooManyRequests || challenges() != issued {
			t.Fatal("a new reset send inside the interval was not refused", i, r.StatusCode)
		}
	}
	if r, stored := call("/v1/otp/send", request, "email-reset-original", browser, origin); r.StatusCode != http.StatusAccepted || !bytes.Equal(stored, first) || challenges() != issued {
		t.Fatal("a committed reset replay paid the spent destination budget", r.StatusCode, string(stored))
	}
	completion := map[string]any{"flowID": string(flow.FlowID), "sendCommandID": sent.CommandID, "code": code, "newPassword": "synthetic-email-otp-reset-password"}
	if p.pendingSecurityKeyAtCompletion {
		// As the pending writer does for a known-empty account, the key also
		// advances the factor authority generation the completion fences on.
		seedReferencePendingSecurityKeys(t, ctx, f, user, 1)
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND active_factors=0`, otpTenant, string(user)); err != nil {
			t.Fatal(err)
		}
		r, body := call("/v1/otp/password-reset", completion, "", browser, origin)
		var denied otphttp.PasswordResetResponse
		if r.StatusCode == 200 || json.Unmarshal(body, &denied) != nil || denied.Completed || denied.CredentialVersion != 0 || !readSession(cookies) {
			t.Fatal("reset completed over a security key that went pending after the request", r.StatusCode, denied.Error)
		}
		oldResponse, old := login("synthetic-registration-password")
		if oldResponse.StatusCode != 200 || !old.SignedIn {
			t.Fatal("denied completion changed the predecessor password", oldResponse.StatusCode, old.Error)
		}
		p.proven = true
		return
	}
	if p.wrongCodeOnly {
		wrong := "000000"
		if code == wrong {
			wrong = "000001"
		}
		completion["code"] = wrong
		r, body := call("/v1/otp/password-reset", completion, "", browser, origin)
		var denied otphttp.PasswordResetResponse
		if err := json.Unmarshal(body, &denied); err != nil {
			t.Fatal("wrong-code response was not the selected typed contract", r.StatusCode)
		}
		// Kernel's original counted-denial attachment returns NotCommitted plus
		// ConflictError. This exact409 is not a reused-command conflict: require
		// distinct original correlation and the real one-attempt debit below.
		if r.StatusCode != 409 || denied.Error != "conflict" || denied.CommitOutcome != "not_committed" || denied.CommandID == "" || denied.CommandID == sent.CommandID || denied.Completed || denied.SessionsRevoked || denied.CredentialVersion != 0 || denied.Recovery == nil || !readSession(cookies) {
			t.Fatalf("wrong-code disposition: status=%d error=%s outcome=%s command=%t recovery=%t", r.StatusCode, denied.Error, denied.CommitOutcome, denied.CommandID != "", denied.Recovery != nil)
		}
		var used, failed int
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT used_attempts,failed_attempts,state FROM `+p.otpSchema+`.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(sent.CommandID)).Scan(&used, &failed, &state); err != nil || used != 1 || failed != 1 || state != "issued" {
			t.Fatal("wrong-code response did not retain exactly one native failed debit", err)
		}
		beforeRecovery := p.screens.Load()
		r, body = call("/v1/otp/password-reset/recover", map[string]any{"flowID": string(flow.FlowID), "recovery": denied.Recovery}, "", withoutDevice, origin)
		var failedHistory otphttp.PasswordResetResponse
		if err := json.Unmarshal(body, &failedHistory); err != nil {
			t.Fatal("wrong-code recovery response was not the selected typed contract", r.StatusCode)
		}
		// Historical denied receipt remains NotCommitted plus ForbiddenError;
		// transport preserves that exact metadata with403/denied, not success.
		if r.StatusCode != 403 || failedHistory.Error != "denied" || failedHistory.Completed || failedHistory.CommandID != denied.CommandID || failedHistory.CommitOutcome != "not_committed" || failedHistory.SessionsRevoked || failedHistory.CredentialVersion != 0 || failedHistory.Recovery == nil || *failedHistory.Recovery != *denied.Recovery || p.screens.Load() != beforeRecovery {
			t.Fatal("wrong-code recovery retried password work", r.StatusCode, failedHistory.Error)
		}
		r, repeated := call("/v1/otp/password-reset/recover", map[string]any{"flowID": string(flow.FlowID), "recovery": denied.Recovery}, "", withoutDevice, origin)
		if r.StatusCode != 403 || !bytes.Equal(body, repeated) || p.screens.Load() != beforeRecovery {
			t.Fatal("original denied history changed or repeated password work")
		}
		if err := f.pool.Raw().QueryRow(ctx, `SELECT used_attempts,failed_attempts,state FROM `+p.otpSchema+`.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(sent.CommandID)).Scan(&used, &failed, &state); err != nil || used != 1 || failed != 1 || state != "issued" {
			t.Fatal("original recovery changed the native attempt debit", err)
		}
		oldResponse, old := login("synthetic-registration-password")
		if oldResponse.StatusCode != 200 || !old.SignedIn || !readSession(oldResponse.Cookies()) || !readSession(cookies) {
			t.Fatal("wrong code changed predecessor password/session authority", oldResponse.StatusCode, old.Error)
		}
		p.proven = true
		return
	}
	r, body := call("/v1/otp/password-reset", completion, "", withoutDevice, origin)
	if r.StatusCode != 400 {
		t.Fatal("missing signed device admitted consuming reset", r.StatusCode)
	}
	r, body = call("/v1/otp/password-reset", completion, "", browser, origin)
	var reset otphttp.PasswordResetResponse
	if r.StatusCode != 200 || json.Unmarshal(body, &reset) != nil || !reset.Completed || !reset.SessionsRevoked || reset.CredentialVersion != 2 || reset.Recovery == nil || readSession(cookies) {
		t.Fatal("actual reset/session invalidation", r.StatusCode, reset.Error)
	}
	var activeAfter, revokedAfter int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER(WHERE state='active'),count(*) FILTER(WHERE state='revoked') FROM `+p.sessionSchema+`.sessions WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&activeAfter, &revokedAfter); err != nil || activeAfter != 0 || revokedAfter < activeBefore {
		t.Fatal("native reset did not persist predecessor revocation", err)
	}
	screened := p.screens.Load()
	r, body = call("/v1/otp/password-reset", completion, "", browser, origin)
	var replay otphttp.PasswordResetResponse
	if r.StatusCode < 400 || json.Unmarshal(body, &replay) != nil || replay.Completed || p.screens.Load() != screened {
		t.Fatal("replayed code reran password preparation", r.StatusCode)
	}
	historyRequest := map[string]any{"flowID": string(flow.FlowID), "recovery": reset.Recovery}
	r, history := call("/v1/otp/password-reset/recover", historyRequest, "", withoutDevice, origin)
	var recovered otphttp.PasswordResetResponse
	if r.StatusCode != 200 || json.Unmarshal(history, &recovered) != nil || recovered.Completed || recovered.CommitOutcome != "committed" || recovered.CredentialVersion != 2 || !recovered.SessionsRevoked || recovered.CommandID != reset.CommandID {
		t.Fatal("original committed reset recovery", r.StatusCode, recovered.Error)
	}
	r, again := call("/v1/otp/password-reset/recover", historyRequest, "", withoutDevice, origin)
	if r.StatusCode != 200 || !bytes.Equal(history, again) || p.screens.Load() != screened {
		t.Fatal("original history changed or repeated password work")
	}
	oldResponse, old := login("synthetic-registration-password")
	if oldResponse.StatusCode == 200 || old.SignedIn || len(oldResponse.Cookies()) != 0 {
		t.Fatal("predecessor password still authenticated")
	}
	newResponse, fresh := login("synthetic-email-otp-reset-password")
	if newResponse.StatusCode != 200 || !fresh.SignedIn || fresh.SessionID == "" || len(newResponse.Cookies()) == 0 || !readSession(newResponse.Cookies()) {
		t.Fatal("replacement password did not issue genuine native session", newResponse.StatusCode, fresh.Error)
	}
	p.proven = true
}

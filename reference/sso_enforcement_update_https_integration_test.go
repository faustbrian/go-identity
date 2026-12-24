//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// The caller owns the selected HTTPS graph and genuine password/TOTP journey,
// including its enabled provider, verified domain and minimal disabled v1 policy.
// proveReferenceSSOEnforcementUpdateHTTPS drives the v1 browser update for
// every domain in domains, each routed to its own enabled provider; providers
// must not appear in any response.
func proveReferenceSSOEnforcementUpdateHTTPS(t *testing.T, ctx context.Context, stores liveStores, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, org organization.ID, providers []sso.ProviderID, domains []string) {
	t.Helper()
	endpoint, err := url.Parse(base)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		client == nil || len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly || csrf == "" || org == "" || len(providers) == 0 || len(domains) != len(providers) {
		t.Fatal("enforcement HTTPS witness requires the selected graph and original authenticated browser custody")
	}
	if stores.config.Session == nil || stores.config.PasswordSignin == nil {
		t.Fatal("enforcement HTTPS witness requires the native password/session owner")
	}
	native := stores.config.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	sessions, err := sessionpg.NewMFAPasswordSessionService(stores.pool, sessionpg.SessionServiceConfig{Repository: native.Execution.Repository,
		Profile: stores.config.PasswordSignin.Native.Profile, Validation: validation})
	if err != nil {
		t.Fatal("compose original primary session reader", err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil {
		t.Fatal("enforcement browser session is not current", err)
	}
	actor, err := current.Session.Bindings()
	factor, factorErr := current.Session.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil || actor.Authentication.Proof.Method != "password" || factor.Method != "totp" {
		t.Fatal("enforcement browser lacks genuine original password/TOTP provenance")
	}

	sorted := slices.Sorted(slices.Values(domains))
	type projection struct {
		PolicyVersion uint64 `json:"policyVersion"`
		Mode          string `json:"mode"`
		Completion    struct {
			CommandID string `json:"commandID"`
			Outcome   string `json:"outcome"`
		} `json:"completion"`
	}
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	invoke := func(body any, key, synchronizer string, browser []*http.Cookie) (int, []byte, projection) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/sso/enforcement/update", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("Idempotency-Key", key)
		if synchronizer != "" {
			request.Header.Set("X-CSRF-Token", synchronizer)
		}
		for _, cookie := range browser {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("selected enforcement HTTPS transport failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || response.TLS == nil || len(data) > 4096 || response.Header.Get("Content-Type") != "application/json" ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Location") != "" {
			t.Fatal("enforcement response violated bounded credential-free JSON custody")
		}
		secrets := []string{cookies[0].Value, csrf, key, factor.FactorID, string(actor.UserID)}
		for _, provider := range providers {
			secrets = append(secrets, string(provider))
		}
		for _, secret := range secrets {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("enforcement response disclosed browser, request or private recovery/provider fields")
			}
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &fields) != nil {
			t.Fatal("enforcement response is not a JSON metadata object")
		}
		var result projection
		if response.StatusCode == http.StatusOK {
			if len(fields) != 4 || fields["policyVersion"] == nil || fields["mode"] == nil || fields["verifiedDomains"] == nil || fields["completion"] == nil {
				t.Fatal("enforcement success disclosed fields outside its safe v1 projection")
			}
			var returned []string
			if json.Unmarshal(fields["verifiedDomains"], &returned) != nil || !slices.Equal(returned, sorted) {
				t.Fatal("enforcement success did not return exactly the declared domain set", returned)
			}
			if json.Unmarshal(fields["policyVersion"], &result.PolicyVersion) != nil || json.Unmarshal(fields["mode"], &result.Mode) != nil ||
				json.Unmarshal(fields["completion"], &result.Completion) != nil || result.Completion.CommandID == "" || result.Completion.Outcome != "committed" {
				t.Fatal("enforcement success omitted its policy version or committed completion")
			}
		} else {
			var code string
			if len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code == "" {
				t.Fatal("enforcement rejection disclosed policy, receipt or recovery output")
			}
		}
		return response.StatusCode, data, result
	}

	type persisted struct {
		version, mode                                      string
		user, totp, enrollment, authority                  string
		commands, audits, events, grants, recoverySessions int64
	}
	read := func() persisted {
		t.Helper()
		var p persisted
		err := stores.pool.Raw().QueryRow(ctx, `SELECT version::text,mode,
 COALESCE(recovery_user_id,''),COALESCE(recovery_totp_id,''),COALESCE(recovery_totp_version::text,''),COALESCE(recovery_factor_authority_version::text,''),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.enforcement.update'),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.enforcement.update' AND outcome=1 AND subject_type='organization' AND subject_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.purpose='identity.sso.enforcement.update'),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.sso.break-glass.consume'),
 (SELECT count(*) FROM session_store.sso_recovery_sessions WHERE tenant_id=$1)
 FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)).Scan(
			&p.version, &p.mode, &p.user, &p.totp, &p.enrollment, &p.authority, &p.commands, &p.audits, &p.events, &p.grants, &p.recoverySessions)
		if err != nil {
			t.Fatal("read narrow persisted enforcement policy and lifecycle effects", err)
		}
		return p
	}
	baseline := read()
	if baseline.version != "1" || baseline.mode != "disabled" || baseline.user != "" || baseline.totp != "" || baseline.enrollment != "" || baseline.authority != "" {
		t.Fatal("HTTPS enforcement journey did not start from a minimal persisted disabled v1 policy")
	}
	assertState := func(version, mode string, mutations int64) persisted {
		t.Helper()
		p := read()
		if p.version != version || p.mode != mode || p.commands != baseline.commands+mutations || p.audits != baseline.audits+mutations ||
			p.events != baseline.events+mutations || p.grants != baseline.grants || p.recoverySessions != baseline.recoverySessions {
			t.Fatalf("enforcement persisted policy or exact-once effects differ: version=%s mode=%s mutations=%d", p.version, p.mode, mutations)
		}
		if mode == "required" {
			if p.user != string(actor.UserID) || p.totp != factor.FactorID || p.enrollment != strconv.FormatUint(factor.EnrollmentVersion, 10) ||
				p.authority != strconv.FormatUint(factor.FactorAuthorityVersion, 10) {
				t.Fatal("required enforcement did not derive its exact recovery binding from the genuine browser")
			}
		} else if p.user != "" || p.totp != "" || p.enrollment != "" || p.authority != "" {
			t.Fatal("disabled policy retained recovery exclusions")
		}
		return p
	}
	assertCompletion := func(result projection) {
		t.Helper()
		command, err := base64.RawURLEncoding.DecodeString(result.Completion.CommandID)
		if err != nil {
			t.Fatal("enforcement completion has an invalid command identity")
		}
		var audits, events int64
		err = stores.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.tenant_id=$2
  AND r.action='identity.sso.enforcement.update' AND r.outcome=1 AND r.actor_id=$3 AND r.subject_type='organization' AND r.subject_id=$4),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, command, otpTenant, string(actor.UserID), string(org)).Scan(&audits, &events)
		if err != nil || audits != 1 || events != 1 {
			t.Fatal("enforcement completion did not identify one real actor-bound audit and lifecycle effect", err)
		}
	}

	exclusion := readOwnRecoveryExclusion(t, ctx, &transport, base, origin, org, csrf, cookies)
	if exclusion["userID"] != string(actor.UserID) || exclusion["factorID"] != factor.FactorID ||
		exclusion["enrollmentVersion"] != float64(factor.EnrollmentVersion) || exclusion["factorAuthorityVersion"] != float64(factor.FactorAuthorityVersion) {
		t.Fatal("the own-exclusion read did not return the browser's genuine derived recovery exclusion")
	}
	if read() != baseline {
		t.Fatal("the own-exclusion read changed policy or recorded effects")
	}
	// There is no user selector: naming any user is refused before native
	// work, so another user's exclusion can be neither read nor probed.
	selector, err := json.Marshal(map[string]any{"organizationID": org, "userID": "another-enforcement-user"})
	if err != nil {
		t.Fatal(err)
	}
	probe, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/sso/enforcement/recovery-exclusion", bytes.NewReader(selector))
	if err != nil {
		t.Fatal(err)
	}
	probe.Header.Set("Content-Type", "application/json")
	probe.Header.Set("Origin", origin)
	probe.Header.Set("X-CSRF-Token", csrf)
	for _, cookie := range cookies {
		probe.AddCookie(cookie)
	}
	probed, err := transport.Do(probe)
	if err != nil {
		t.Fatal(err)
	}
	_ = probed.Body.Close()
	if probed.StatusCode != http.StatusBadRequest {
		t.Fatal("a user selector reached the own-exclusion read", probed.StatusCode)
	}
	exclusion["policyVersion"] = 2
	required := map[string]any{"organizationID": org, "expectedVersion": 1, "mode": "required", "verifiedDomains": domains, "recoveryExclusions": []any{exclusion}}
	for _, denial := range []struct {
		name    string
		csrf    string
		cookies []*http.Cookie
	}{
		{"missing-browser", csrf, nil},
		{"missing-synchronizer", "", cookies},
	} {
		status, _, _ := invoke(required, "enforcement-https-"+denial.name, denial.csrf, denial.cookies)
		if status != http.StatusForbidden || read() != baseline {
			t.Fatal(denial.name, "admitted enforcement effects or disclosed a successor", status)
		}
	}

	const activationKey = "reference-enforcement-https-required"
	status, activatedWire, activated := invoke(required, activationKey, csrf, cookies)
	if status != http.StatusOK || activated.PolicyVersion != 2 || activated.Mode != "required" {
		var mappings int
		err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings
 WHERE tenant_id=$1 AND actor_id=$2 AND route_id='identity.sso.enforcement.update'`, otpTenant, string(actor.UserID)).Scan(&mappings)
		t.Fatal("selected HTTPS update did not commit required v2", status, "mapping count", mappings, "read error", err)
	}
	assertCompletion(activated)
	requiredState := assertState("2", "required", 1)
	status, retryWire, retry := invoke(required, activationKey, csrf, cookies)
	if status != http.StatusOK || retry != activated || !bytes.Equal(retryWire, activatedWire) || read() != requiredState {
		t.Fatal("exact activation retry did not recover its original response without reapplying", status)
	}
	// The browser holds no command ID: the same key with another request is
	// the same mapped command's conflict, never a new command.
	changed := map[string]any{"organizationID": org, "expectedVersion": 1, "mode": "required", "verifiedDomains": domains[:1], "recoveryExclusions": []any{exclusion}}
	if status, _, _ := invoke(changed, activationKey, csrf, cookies); status != http.StatusConflict || read() != requiredState {
		t.Fatal("the same key with another request was not a conflict without effects", status)
	}

	wrongDomain := map[string]any{"organizationID": org, "expectedVersion": 2, "mode": "disabled", "verifiedDomains": []string{"other-enforcement.example.invalid"}, "recoveryExclusions": []any{}}
	status, wrongWire, _ := invoke(wrongDomain, "reference-enforcement-https-disabled-wrong", csrf, cookies)
	// The refused command is journaled as aborted, with no audit or event.
	afterConflict := read()
	expected := requiredState
	expected.commands++
	if status != http.StatusConflict || afterConflict != expected {
		t.Fatal("HTTPS disable with a domain other than the recorded one did not conflict without effects", status)
	}
	stale := map[string]any{"organizationID": org, "expectedVersion": 1, "mode": "disabled", "verifiedDomains": domains, "recoveryExclusions": []any{}}
	status, staleWire, _ := invoke(stale, "reference-enforcement-https-disabled-stale", csrf, cookies)
	if status != http.StatusConflict || !bytes.Equal(staleWire, wrongWire) {
		t.Fatal("wrong-domain 409 body differs from a stale-revision 409 body", status)
	}
	if afterStale := read(); afterStale.version != "2" || afterStale.mode != "required" || afterStale.audits != requiredState.audits {
		t.Fatal("stale-revision disable changed the required policy")
	}
	// Count the aborted commands both refusals journaled.
	baseline.commands += read().commands - requiredState.commands
	disabled := map[string]any{"organizationID": org, "expectedVersion": 2, "mode": "disabled", "verifiedDomains": domains, "recoveryExclusions": []any{}}
	status, disabledWire, deactivated := invoke(disabled, "reference-enforcement-https-disabled", csrf, cookies)
	if status != http.StatusOK || deactivated.PolicyVersion != 3 || deactivated.Mode != "disabled" || deactivated.Completion.CommandID == activated.Completion.CommandID {
		t.Fatal("distinct HTTPS update did not commit disabled v3 with a distinct command", status)
	}
	assertCompletion(deactivated)
	disabledState := assertState("3", "disabled", 2)
	status, retryWire, retry = invoke(disabled, "reference-enforcement-https-disabled", csrf, cookies)
	if status != http.StatusOK || retry != deactivated || !bytes.Equal(retryWire, disabledWire) || read() != disabledState {
		t.Fatal("exact disable retry did not recover v3 without reapplying", status)
	}
	status, retryWire, retry = invoke(required, activationKey, csrf, cookies)
	if status != http.StatusOK || retry != activated || !bytes.Equal(retryWire, activatedWire) || read() != disabledState {
		t.Fatal("original activation retry did not recover v2 while current policy remained disabled v3", status)
	}
}

// readOwnRecoveryExclusion obtains the caller's own derived recovery exclusion
// the way a browser does, through the selected read on the original cookie,
// exact origin and synchronizer.
func readOwnRecoveryExclusion(t *testing.T, ctx context.Context, client *http.Client, base, origin string, org organization.ID, csrf string, cookies []*http.Cookie) map[string]any {
	t.Helper()
	wire, err := json.Marshal(map[string]any{"organizationID": org})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/sso/enforcement/recovery-exclusion", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	request.Header.Set("X-CSRF-Token", csrf)
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("own-exclusion read transport failed", err)
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
	closeErr := response.Body.Close()
	var out map[string]any
	if readErr != nil || closeErr != nil || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" ||
		len(response.Header.Values("Set-Cookie")) != 0 || json.Unmarshal(data, &out) != nil || len(out) != 4 {
		t.Fatal("own-exclusion read was not a bounded no-store record", response.StatusCode, string(data))
	}
	return out
}

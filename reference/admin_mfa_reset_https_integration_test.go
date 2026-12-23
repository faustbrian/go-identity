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
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresAdminMFAResetHTTPS(t *testing.T) {
	// The native recovery journey supplies the genuine administrator, approver
	// and target; only the reset itself moves to browser HTTPS.
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		adminMFARecoveryIssueGo: true, adminMFAResetHTTP: true,
	}, true)
}

func configureReferenceAdminMFAResetHTTPS(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if c.AdminMFAReset == nil || c.Session == nil || c.HTTPRate == nil {
		t.Fatal("administrative reset HTTP requires the selected native reset, session and shared rate owners")
	}
	c.HTTPAdminMFAReset = &reference.HTTPAdminMFAResetConfiguration{
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, Timeout: c.AdminMFARecoveryIssue.Timeout,
		AdminNamespace: "reference-mfa-reset-admin", AdminKey: [32]byte{234},
		Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
			if event.Operation != "identity.admin.mfa-reset" || event.Reason != "limited" && event.Reason != "unavailable" {
				t.Error("administrative reset quota lost its exact operation or redacted denial reason")
			}
			return ctx.Err()
		},
	}
}

type referenceAdminMFAResetChannel struct {
	identifier                                              identity.IdentifierID
	identifierVersion, verificationVersion                  uint64
	userAuthority, identifierAuthority, credentialAuthority uint64
}

// proveReferenceAdminMFAResetHTTPS drives refusals, the commit, the same-key
// replay and the changed-intent conflict through actual HTTPS, and returns
// the committed native result the journey's effect checks then verify.
func proveReferenceAdminMFAResetHTTPS(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, approverCookies []*http.Cookie, approverCSRF string, intent mfa.AdminMFAResetIntent, approval, second mfa.AdminMFAResetApprovalReference, channel referenceAdminMFAResetChannel, authority func() uint64) mfa.AdminMFAResetResult {
	t.Helper()
	if !strings.HasPrefix(base, "https://") || len(cookies) != 1 || len(approverCookies) != 1 || csrf == "" || approverCSRF == "" {
		t.Fatal("browser reset requires the genuine administrator and approver HTTPS sessions")
	}
	s := intent.Spec()
	if s.Target != mfa.AllFactors {
		t.Fatal("journey reset intent is expected to select all factors")
	}
	body := map[string]any{
		"approvalReference": string(approval.ID()), "targetSubjectID": s.UserID, "approverID": s.ApproverID,
		"target": "all", "expectedAuthorityVersion": s.ExpectedAuthorityVersion, "reason": s.Reason,
		"identifierKind": "email", "identifierID": channel.identifier,
		"identifierVersion": channel.identifierVersion, "verificationVersion": channel.verificationVersion,
		"userAuthorityVersion": channel.userAuthority, "identifierAuthorityVersion": channel.identifierAuthority, "credentialAuthorityVersion": channel.credentialAuthority,
	}
	with := func(field string, value any) map[string]any {
		changed := make(map[string]any, len(body))
		for k, v := range body {
			changed[k] = v
		}
		changed[field] = value
		return changed
	}
	type call struct {
		body        map[string]any
		key, origin string
		cookie      *http.Cookie
		csrf        string
	}
	invoke := func(c call) (int, map[string]json.RawMessage) {
		t.Helper()
		wire, err := json.Marshal(c.body)
		if err != nil {
			t.Fatal("encode closed browser reset request")
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/admin/mfa-reset", bytes.NewReader(wire))
		if err != nil {
			t.Fatal("construct browser reset request")
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", c.origin)
		request.Header.Set("X-CSRF-Token", c.csrf)
		request.Header.Set("Idempotency-Key", c.key)
		request.AddCookie(c.cookie)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("browser reset HTTPS transport failed")
		}
		wireResponse, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wireResponse) > 4096 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("browser reset did not preserve bounded no-store credential-free output", c.key, response.StatusCode)
		}
		// The shared transport origin guard refuses before the handler with
		// its own fixed text marker; the handler itself always answers JSON.
		if response.StatusCode == http.StatusForbidden && strings.HasPrefix(response.Header.Get("Content-Type"), "text/plain") && strings.TrimSpace(string(wireResponse)) == "identity.http.origin_denied" {
			return response.StatusCode, map[string]json.RawMessage{"error": json.RawMessage(`"identity.http.origin_denied"`), "commitOutcome": json.RawMessage(`"none"`)}
		}
		if !strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
			t.Fatal("browser reset did not preserve bounded no-store credential-free JSON", c.key, response.StatusCode, response.Header.Get("Cache-Control"), response.Header.Get("Content-Type"), len(response.Cookies()), string(wireResponse))
		}
		if bytes.Contains(wireResponse, []byte(s.Reason)) || bytes.Contains(wireResponse, []byte(approval.ID())) {
			t.Fatal("browser reset echoed write-only input")
		}
		var projection map[string]json.RawMessage
		if json.Unmarshal(wireResponse, &projection) != nil {
			t.Fatal("browser reset returned invalid safe JSON projection")
		}
		return response.StatusCode, projection
	}
	field := func(projection map[string]json.RawMessage, name string) string {
		t.Helper()
		var value string
		if json.Unmarshal(projection[name], &value) != nil {
			t.Fatal("browser reset lost required projection field", name)
		}
		return value
	}
	admin := func(b map[string]any, key string) call {
		return call{body: b, key: key, origin: origin, cookie: cookies[0], csrf: csrf}
	}
	refusals := []struct {
		name   string
		call   call
		status int
		code   string
	}{
		{"unknown session", call{body: body, key: "m13-http-reset-unknown-session", origin: origin, cookie: &http.Cookie{Name: cookies[0].Name, Value: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}, csrf: csrf}, http.StatusUnauthorized, "denied"},
		{"foreign origin", call{body: body, key: "m13-http-reset-origin", origin: "https://foreign.example", cookie: cookies[0], csrf: csrf}, http.StatusForbidden, "identity.http.origin_denied"},
		{"another session's synchronizer", call{body: body, key: "m13-http-reset-csrf", origin: origin, cookie: cookies[0], csrf: approverCSRF}, http.StatusForbidden, "denied"},
		{"swapped roles", call{body: with("approverID", s.AdministratorID), key: "m13-http-reset-swapped", origin: origin, cookie: approverCookies[0], csrf: approverCSRF}, http.StatusForbidden, "denied"},
		{"self approval", admin(with("approverID", s.AdministratorID), "m13-http-reset-self"), http.StatusBadRequest, "invalid_request"},
		{"unknown approval", admin(with("approvalReference", "AAAAAAAAAAAAAAAAAAAADw"), "m13-http-reset-unknown-approval"), http.StatusForbidden, "denied"},
		// The approval binds the exact intent digest, so any other expected
		// factor authority is an unapproved intent before any version fence.
		{"unapproved factor authority", admin(with("expectedAuthorityVersion", s.ExpectedAuthorityVersion+1), "m13-http-reset-other-version"), http.StatusForbidden, "denied"},
	}
	for _, refusal := range refusals {
		status, out := invoke(refusal.call)
		if status != refusal.status || field(out, "error") != refusal.code || field(out, "commitOutcome") == "committed" {
			t.Fatal("browser reset refusal mapped wrongly", refusal.name, status, field(out, "error"))
		}
	}
	status, first := invoke(admin(body, "m13-http-reset"))
	var reset bool
	var version uint64
	if status != http.StatusOK || len(first) != 4 || json.Unmarshal(first["reset"], &reset) != nil || !reset ||
		json.Unmarshal(first["authorityVersion"], &version) != nil || version != s.ExpectedAuthorityVersion+1 || field(first, "commitOutcome") != "committed" {
		t.Fatal("browser reset did not return exactly reset/commandID/committed/authorityVersion", status)
	}
	command, err := identity.ParseCommandID(field(first, "commandID"))
	if err != nil || command == approval.ID() {
		t.Fatal("browser reset did not return a distinct native command", err)
	}
	if status, replay := invoke(admin(body, "m13-http-reset")); status != http.StatusOK || !reflect.DeepEqual(replay, first) {
		t.Fatal("same-key browser reset retry changed its original projection", status)
	}
	if status, changed := invoke(admin(with("reason", s.Reason+" changed"), "m13-http-reset")); status != http.StatusConflict || field(changed, "error") != "conflict" || field(changed, "commitOutcome") == "committed" {
		t.Fatal("same-key changed-intent browser reset did not conflict", status)
	}
	// The first approval is spent; a fresh key cannot reuse it.
	if status, spent := invoke(admin(body, "m13-http-reset-spent")); status != http.StatusForbidden || field(spent, "error") != "denied" || field(spent, "commitOutcome") == "committed" {
		t.Fatal("fresh-key reset reused a spent approval", status, field(spent, "error"))
	}
	// The unused second approval of the same intent now meets the factor
	// authority the commit moved. The native owner fails closed on stale
	// authority with a definite denial, never a retryable conflict, and the
	// authority does not move again.
	moved := authority()
	if moved != version {
		t.Fatal("committed reset did not leave the factor authority at its result version", moved, version)
	}
	if status, stale := invoke(admin(with("approvalReference", string(second.ID())), "m13-http-reset-stale")); status != http.StatusForbidden || field(stale, "error") != "denied" || field(stale, "commitOutcome") != "none" || authority() != moved {
		t.Fatal("reset over a stale factor authority was not a definite non-commit", status, field(stale, "error"), field(stale, "commitOutcome"))
	}
	return mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted, AuthorityVersion: version}
}

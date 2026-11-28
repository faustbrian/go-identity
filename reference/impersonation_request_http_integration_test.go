//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresImpersonationKeyedRequestHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, impersonationKeyedRequest: true,
	}, true)
}

func configureReferenceImpersonationKeyedRequest(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferenceImpersonation(t, c, origin)
	c.HTTPImpersonation = nil
	c.HTTPImpersonationRequest = &reference.HTTPImpersonationRequestConfiguration{
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
		AdminNamespace: "reference-impersonation-request", AdminKey: [32]byte{0xd4},
		Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("unexpected request quota rejection in the isolated configuration")
			return ctx.Err()
		},
		KeyedRequest: impersonationpg.KeyedRequestCustody{
			ConfigurationID: "reference-impersonation-request-v1", ActiveKey: "request-binding-v1",
			Keys: map[string][]byte{"request-binding-v1": bytes.Repeat([]byte{0xd5}, 32)},
		},
	}
}

// Named grant authority, request-key admission and historical disclosure are
// distinct decisions. None grants another ordinary actor access to this key.
type referenceImpersonationKeyedRequestPolicy struct {
	mu              sync.RWMutex
	actor           identity.UserID
	target          identity.UserID
	command         identity.CommandID
	reviewer        identity.UserID
	reviewGrant     impersonation.GrantID
	approvalCommand identity.CommandID
}

func (p *referenceImpersonationKeyedRequestPolicy) selectRequester(actor, target identity.UserID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.actor, p.target = actor, target
}

func (p *referenceImpersonationKeyedRequestPolicy) selectRecovery(command identity.CommandID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.command = command
}

func (p *referenceImpersonationKeyedRequestPolicy) selectApproval(reviewer identity.UserID, grant impersonation.GrantID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reviewer, p.reviewGrant = reviewer, grant
}

func (p *referenceImpersonationKeyedRequestPolicy) selectApprovalRecovery(command identity.CommandID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.approvalCommand = command
}

func (p *referenceImpersonationKeyedRequestPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action != "identity.impersonation.request" && c.Request.Action != "identity.impersonation.approve" {
		return (referenceImpersonationPolicy{}).Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	r := c.Request
	approval := r.Action == "identity.impersonation.approve"
	if approval && p.reviewer == "" {
		return (referenceImpersonationPolicy{}).Decide(ctx, c)
	}
	actor, command, record := p.actor, p.command, string(p.command)
	if approval {
		actor, command, record = p.reviewer, p.approvalCommand, string(p.reviewGrant)
	}
	denied := authorization.Decision{Outcome: authorization.Deny, Revision: 9}
	if actor == "" || p.target == "" || r.Tenant != otpTenant || c.PolicyRevision != 9 ||
		r.Subject.Kind != authorization.SubjectUser || r.Subject.ID != authorization.SubjectID(actor) {
		return denied, nil
	}
	if r.Resource.Type == "identity.request-admission" {
		admission, _ := r.Resource.Attributes["identity.request.admission"].Bool()
		method, _ := r.Resource.Attributes["identity.request.method"].String()
		if r.Resource.ID == authorization.ResourceID(r.Action) && admission && method == http.MethodPost {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		return denied, nil
	}
	if r.Resource.Type != "identity.user" || r.Resource.ID != authorization.ResourceID(p.target) {
		return denied, nil
	}
	if recovery, _ := r.Resource.Attributes["identity.command.recovery"].Bool(); recovery {
		observedCommand, _ := r.Resource.Attributes["identity.command.id"].String()
		observedRecord, _ := r.Resource.Attributes["identity.command.record-id"].String()
		if command != "" && observedCommand == string(command) && observedRecord == record && c.CorrelationID == string(command) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		return denied, nil
	}
	if approval {
		grant, exactGrant := r.Attributes["impersonation.grant-id"].String()
		if p.reviewGrant == "" || !exactGrant || grant != string(p.reviewGrant) {
			return denied, nil
		}
	}
	scope, exactScope := r.Attributes["impersonation.scope"].StringSet()
	if exactScope && len(scope) == 1 && scope[0] == "profile.read" {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return denied, nil
}

// The caller supplies the existing PostgreSQL/TLS graph and real password/TOTP
// actors. A pending request must never issue an ordinary or child credential.
func proveReferenceImpersonationKeyedRequestHTTP(t *testing.T, ctx context.Context, native *reference.ImpersonationService, client *http.Client, base, origin string, policy *referenceImpersonationKeyedRequestPolicy, requesterCookies, approverCookies []*http.Cookie, requesterCSRF, approverCSRF string, target identity.UserID, proveApproval bool) {
	t.Helper()
	if native == nil || policy == nil || client == nil || !strings.HasPrefix(base, "https://") {
		t.Fatal("keyed request acceptance requires the real native owner, selected policy and TLS client")
	}
	ordinary := func(cookies []*http.Cookie, csrf string) impersonationpg.Authentication {
		t.Helper()
		var bearer string
		for _, cookie := range cookies {
			if cookie == nil {
				continue
			}
			if cookie.Name == impersonationhttp.ChildCookieName || cookie.Name == impersonationhttp.ChildCSRFCookieName {
				t.Fatal("keyed request requires ordinary administrator cookies without child credentials")
			}
			if cookie.HttpOnly {
				if bearer != "" || !strings.HasPrefix(cookie.Name, "__Host-") {
					t.Fatal("administrator bundle must contain one ordinary host credential")
				}
				bearer = cookie.Value
			}
		}
		if _, err := session.ParseToken(bearer); err != nil {
			t.Fatal("administrator bundle lacks its original session token")
		}
		synchronizer, err := session.ParseCSRFToken(csrf)
		if err != nil {
			t.Fatal("administrator lacks its original CSRF synchronizer")
		}
		return impersonationpg.Authentication{Tenant: otpTenant, Bearer: authentication.NewBearerCredential(bearer), CSRF: synchronizer}
	}
	requester := ordinary(requesterCookies, requesterCSRF)
	approver := ordinary(approverCookies, approverCSRF)
	if requester.Bearer.Token() == approver.Bearer.Token() || requesterCSRF == approverCSRF {
		t.Fatal("keyed request requires distinct original administrator credentials")
	}
	const rawKey = "reference-original-pending-impersonation-request"
	const requestReason = "synthetic private support case request through HTTPS"
	const changedReason = "synthetic different private support case request through HTTPS"
	const approvalReason = "synthetic private pending-grant observation"
	const approvalKey = "reference-original-keyed-impersonation-approval"
	const decisionReason = "synthetic private independent HTTPS approval"
	const changedDecisionReason = "synthetic different private independent HTTPS approval"
	assertSecretFree := func(data []byte) {
		t.Helper()
		for _, secret := range []string{rawKey, requestReason, changedReason, approvalReason, approvalKey, decisionReason, changedDecisionReason, requester.Bearer.Token(), approver.Bearer.Token(), requesterCSRF, approverCSRF} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("keyed request response exposed a credential, private reason or request key")
			}
		}
	}
	// Explicit bundles, never ambient jar state, choose the authenticated actor
	// for both new request admission and retained-result disclosure.
	transport := *client
	transport.Jar = nil
	invoke := func(method, path string, body any, cookies []*http.Cookie, csrf, requestOrigin, key string) (*http.Response, []byte) {
		t.Helper()
		var payload []byte
		if body != nil {
			var err error
			payload, err = json.Marshal(body)
			if err != nil {
				t.Fatal("cannot encode keyed request acceptance body")
			}
			defer clear(payload)
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal("cannot construct keyed request acceptance request")
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		if requestOrigin != "" {
			request.Header.Set("Origin", requestOrigin)
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			if cookie != nil {
				request.AddCookie(cookie)
			}
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("keyed request HTTPS transport unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		jsonResponse := response.Header.Get("Content-Type") == "application/json"
		corsDenied := requestOrigin == "https://foreign.example.invalid" && response.StatusCode == http.StatusForbidden &&
			response.Header.Get("Content-Type") == "text/plain; charset=utf-8" && string(data) == "identity.http.origin_denied\n"
		if readErr != nil || closeErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || (!jsonResponse && !corsDenied) || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("keyed request response is unbounded, unprotected or mutates credentials", path, response.StatusCode)
		}
		assertSecretFree(data)
		for _, values := range response.Header {
			for _, value := range values {
				assertSecretFree([]byte(value))
			}
		}
		return response, data
	}
	readOriginal := func(cookies []*http.Cookie) sessionhttp.GetResponse {
		t.Helper()
		response, data := invoke(http.MethodGet, "/v1/session/get", nil, cookies, "", "", "")
		var result sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &result) != nil || !result.Authenticated || result.Session == nil || result.Principal == nil || result.Principal.TenantID != otpTenant {
			t.Fatal("original ordinary administrator session is not readable")
		}
		return result
	}
	originalRequester := readOriginal(requesterCookies)
	originalApprover := readOriginal(approverCookies)
	if originalRequester.Principal.UserID == originalApprover.Principal.UserID || originalRequester.Principal.UserID == target || originalApprover.Principal.UserID == target {
		t.Fatal("keyed request requires independent requester, administrator and target users")
	}
	policy.selectRequester(originalRequester.Principal.UserID, target)
	body := map[string]any{
		"targetID": target, "scope": []string{"profile.read"}, "reason": requestReason,
		"durationSeconds": 600, "requiredApprovals": 1,
	}
	const path = "/v1/impersonation/request"
	assertRejectedAt := func(route, key string, input any, cookies []*http.Cookie, csrf string, status int, code string) {
		t.Helper()
		response, data := invoke(http.MethodPost, route, input, cookies, csrf, origin, key)
		var result map[string]json.RawMessage
		var failure struct {
			CommitOutcome string `json:"commitOutcome"`
			Error         string `json:"error"`
		}
		if response.StatusCode != status || json.Unmarshal(data, &result) != nil || json.Unmarshal(data, &failure) != nil || len(result) != 2 || failure.CommitOutcome != "none" || failure.Error != code || result["commandID"] != nil || result["grant"] != nil {
			t.Fatal("keyed request rejection leaked correlation or lost safe noncommitted metadata", response.StatusCode)
		}
	}
	assertRejected := func(input any, cookies []*http.Cookie, csrf string, status int, code string) {
		t.Helper()
		assertRejectedAt(path, rawKey, input, cookies, csrf, status, code)
	}
	assertRejected(body, approverCookies, approverCSRF, http.StatusForbidden, "denied")
	assertRejected(body, requesterCookies, approverCSRF, http.StatusForbidden, "denied")
	foreign, _ := invoke(http.MethodPost, path, body, requesterCookies, requesterCSRF, "https://foreign.example.invalid", rawKey)
	if foreign.StatusCode != http.StatusForbidden {
		t.Fatal("foreign Origin did not reject grant request")
	}

	type requestMetadata struct {
		CommitOutcome string             `json:"commitOutcome"`
		CommandID     identity.CommandID `json:"commandID"`
		Grant         struct {
			GrantID           impersonation.GrantID `json:"grantID"`
			Status            string                `json:"status"`
			Version           uint64                `json:"version"`
			RequiredApprovals int                   `json:"requiredApprovals"`
		} `json:"grant"`
	}
	readGrantMetadata := func(response *http.Response, data []byte, status string, version uint64) requestMetadata {
		t.Helper()
		var result requestMetadata
		var fields, grantFields map[string]json.RawMessage
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &result) != nil || json.Unmarshal(data, &fields) != nil || len(fields) != 3 ||
			json.Unmarshal(fields["grant"], &grantFields) != nil || len(grantFields) != 4 || result.CommitOutcome != "committed" ||
			result.Grant.Status != status || result.Grant.Version != version || result.Grant.RequiredApprovals != 1 {
			t.Fatal("keyed HTTPS decision did not return exact safe grant metadata", response.StatusCode)
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
			t.Fatal("keyed HTTPS decision did not return a valid original command identity")
		}
		if _, err := identity.ParseCommandID(string(result.Grant.GrantID)); err != nil {
			t.Fatal("keyed HTTPS decision did not return a valid original grant identity")
		}
		return result
	}
	readPending := func(response *http.Response, data []byte) requestMetadata {
		t.Helper()
		pending := readGrantMetadata(response, data, "pending_approval", 1)
		if pending.Grant.GrantID != impersonation.GrantID(pending.CommandID) {
			t.Fatal("keyed HTTPS request separated its original command and pending grant")
		}
		return pending
	}
	response, data := invoke(http.MethodPost, path, body, requesterCookies, requesterCSRF, origin, rawKey)
	pending := readPending(response, data)
	policy.selectRecovery(pending.CommandID)
	response, data = invoke(http.MethodPost, path, body, requesterCookies, requesterCSRF, origin, rawKey)
	if replay := readPending(response, data); replay != pending {
		t.Fatal("exact HTTPS request retry replaced the original command or pending grant")
	}
	changed := map[string]any{
		"targetID": target, "scope": []string{"profile.read"}, "reason": changedReason,
		"durationSeconds": 600, "requiredApprovals": 1,
	}
	assertRejected(changed, requesterCookies, requesterCSRF, http.StatusConflict, "conflict")
	assertRejected(body, approverCookies, approverCSRF, http.StatusForbidden, "denied")
	assertRejected(body, requesterCookies, approverCSRF, http.StatusForbidden, "denied")
	response, data = invoke(http.MethodPost, path, body, requesterCookies, requesterCSRF, origin, rawKey)
	if replay := readPending(response, data); replay != pending {
		t.Fatal("conflicting intent or rejected authority changed the original keyed request")
	}

	if proveApproval {
		policy.selectApproval(originalApprover.Principal.UserID, pending.Grant.GrantID)
	}
	// Native preparation independently observes the exact persisted pending
	// grant without executing an approval.
	approvalID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("cannot generate independent pending-grant observation identity")
	}
	reason, err := impersonation.NewReason(approvalReason)
	if err != nil {
		t.Fatal("cannot construct private pending-grant observation reason")
	}
	prepared, err := native.PrepareApproval(ctx, impersonationpg.ApproveInput{
		Authentication: approver, CommandID: approvalID, GrantID: pending.Grant.GrantID, ExpectedVersion: 1, Reason: reason, Network: "127.0.0.1",
	})
	if err != nil {
		t.Fatal("real independent administrator could not observe the exact pending grant")
	}
	binding, err := prepared.Binding()
	if err != nil || binding.CommandID != approvalID || binding.TenantID != otpTenant || identity.UserID(binding.ActorID) != originalApprover.Principal.UserID || binding.UserID != target || binding.RecordID != string(pending.Grant.GrantID) || binding.OperationID != "identity.impersonation.approve" {
		t.Fatal("pending grant did not retain its exact tenant, target and independent administrator boundary")
	}
	if proveApproval {
		const approvalPath = "/v1/impersonation/approve"
		decision := map[string]any{"grantID": pending.Grant.GrantID, "expectedVersion": uint64(1), "reason": decisionReason}
		assertRejectedAt(approvalPath, approvalKey, decision, requesterCookies, requesterCSRF, http.StatusForbidden, "denied")
		assertRejectedAt(approvalPath, approvalKey, decision, approverCookies, requesterCSRF, http.StatusForbidden, "denied")
		foreign, _ := invoke(http.MethodPost, approvalPath, decision, approverCookies, approverCSRF, "https://foreign.example.invalid", approvalKey)
		if foreign.StatusCode != http.StatusForbidden {
			t.Fatal("foreign Origin did not reject independent approval")
		}
		response, data := invoke(http.MethodPost, approvalPath, decision, approverCookies, approverCSRF, origin, approvalKey)
		approved := readGrantMetadata(response, data, "approved", 2)
		if approved.CommandID == pending.CommandID || approved.Grant.GrantID != pending.Grant.GrantID {
			t.Fatal("keyed HTTPS approval lost its distinct command or original pending grant")
		}
		policy.selectApprovalRecovery(approved.CommandID)
		response, data = invoke(http.MethodPost, approvalPath, decision, approverCookies, approverCSRF, origin, approvalKey)
		if replay := readGrantMetadata(response, data, "approved", 2); replay != approved {
			t.Fatal("exact approval retry after advancement replaced the original committed decision")
		}
		changedDecision := map[string]any{"grantID": pending.Grant.GrantID, "expectedVersion": uint64(1), "reason": changedDecisionReason}
		assertRejectedAt(approvalPath, approvalKey, changedDecision, approverCookies, approverCSRF, http.StatusConflict, "conflict")
		assertRejectedAt(approvalPath, approvalKey, decision, requesterCookies, requesterCSRF, http.StatusForbidden, "denied")
		assertRejectedAt(approvalPath, approvalKey, decision, approverCookies, requesterCSRF, http.StatusForbidden, "denied")
		response, data = invoke(http.MethodPost, approvalPath, decision, approverCookies, approverCSRF, origin, approvalKey)
		if replay := readGrantMetadata(response, data, "approved", 2); replay != approved {
			t.Fatal("conflicting or rejected approval replaced the original committed decision")
		}
		// Grant advancement cannot rewrite the original Request receipt.
		response, data = invoke(http.MethodPost, path, body, requesterCookies, requesterCSRF, origin, rawKey)
		if replay := readPending(response, data); replay != pending {
			t.Fatal("independent approval rewrote the original pending Request receipt")
		}
	}
	if !reflect.DeepEqual(readOriginal(requesterCookies), originalRequester) || !reflect.DeepEqual(readOriginal(approverCookies), originalApprover) {
		t.Fatal("keyed request, retries or rejected authority changed an original administrator session")
	}
}

//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresImpersonationRevocationHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, impersonationRevocation: true,
	}, true)
}

func configureReferenceImpersonationRevocation(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferenceImpersonation(t, c, origin)
	c.HTTPImpersonation.AdminNamespace, c.HTTPImpersonation.AdminKey, c.HTTPImpersonation.Denied = "", [32]byte{}, nil
	c.HTTPImpersonationRevocation = &reference.HTTPImpersonationRevocationConfiguration{
		AdminNamespace: "reference-impersonation-revocation", AdminKey: [32]byte{0xd3},
		Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("unexpected administrator quota rejection while revoking the grant")
			return ctx.Err()
		},
	}
}

// Revocation is a separate permission for one ordinary administrator and one
// exact grant. Request, approval and activation keep their existing policies.
type referenceImpersonationRevocationPolicy struct {
	mu      sync.RWMutex
	actor   identity.UserID
	target  identity.UserID
	grantID impersonation.GrantID
	command identity.CommandID
}

func (p *referenceImpersonationRevocationPolicy) selectGrant(actor, target identity.UserID, grantID impersonation.GrantID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.actor, p.target, p.grantID = actor, target, grantID
}

func (p *referenceImpersonationRevocationPolicy) selectRecovery(command identity.CommandID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.command = command
}

func (p *referenceImpersonationRevocationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action != "identity.impersonation.revoke" {
		return (referenceImpersonationPolicy{}).Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	r := c.Request
	grantID, exactGrant := r.Attributes["impersonation.grant-id"].String()
	if recovery, _ := r.Resource.Attributes["identity.command.recovery"].Bool(); recovery {
		command, _ := r.Resource.Attributes["identity.command.id"].String()
		grantID, exactGrant = r.Resource.Attributes["identity.command.record-id"].String()
		exactGrant = exactGrant && p.command != "" && command == string(p.command)
	}
	if p.actor != "" && p.target != "" && p.grantID != "" && r.Tenant == otpTenant && c.PolicyRevision == 9 &&
		r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == authorization.SubjectID(p.actor) &&
		r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.target) &&
		exactGrant && grantID == string(p.grantID) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

// The existing signup graph supplies PostgreSQL, TLS and genuine password/TOTP
// actors; this consumer never seeds an ordinary or derived session directly.
func proveReferenceImpersonationRevocationHTTP(t *testing.T, ctx context.Context, native *reference.ImpersonationService, client *http.Client, base, origin string, policy *referenceImpersonationRevocationPolicy, requesterCookies, approverCookies []*http.Cookie, requesterCSRF, approverCSRF string, target identity.UserID) {
	t.Helper()
	if native == nil || policy == nil || client == nil || !strings.HasPrefix(base, "https://") {
		t.Fatal("revocation acceptance requires the real native owner, selected policy and TLS client")
	}
	ordinary := func(cookies []*http.Cookie, csrf string) impersonationpg.Authentication {
		t.Helper()
		var bearer string
		for _, cookie := range cookies {
			if cookie == nil {
				continue
			}
			if cookie.Name == impersonationhttp.ChildCookieName || cookie.Name == impersonationhttp.ChildCSRFCookieName {
				t.Fatal("revocation requires an ordinary administrator bundle without child credentials")
			}
			if cookie.HttpOnly {
				if bearer != "" || !strings.HasPrefix(cookie.Name, "__Host-") {
					t.Fatal("administrator bundle must contain one ordinary host credential")
				}
				bearer = cookie.Value
			}
		}
		if _, err := session.ParseToken(bearer); err != nil {
			t.Fatal("administrator bundle lacks an original session token")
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
		t.Fatal("revocation requires distinct original administrator credentials")
	}

	const requestReasonText = "synthetic private support request before revocation"
	const approvalReasonText = "synthetic private independent approval before revocation"
	const revocationReasonText = "synthetic private administrator revocation"
	secrets := []string{requester.Bearer.Token(), approver.Bearer.Token(), requesterCSRF, approverCSRF, requestReasonText, approvalReasonText, revocationReasonText}
	assertSecretFree := func(data []byte) {
		t.Helper()
		for _, secret := range secrets {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("revocation response exposed credential or private reason material")
			}
		}
	}
	// Only explicit bundles choose the ordinary actor; ambient jar state cannot
	// silently substitute the requester or carry a child credential into revoke.
	transport := *client
	transport.Jar = nil
	invoke := func(method, path string, body any, cookies []*http.Cookie, csrf, requestOrigin, key string) (*http.Response, []byte) {
		t.Helper()
		var payload []byte
		if body != nil {
			var err error
			payload, err = json.Marshal(body)
			if err != nil {
				t.Fatal("cannot encode revocation acceptance request")
			}
			defer clear(payload)
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal("cannot construct revocation acceptance request")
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
			t.Fatal("revocation HTTPS transport unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		jsonResponse := response.Header.Get("Content-Type") == "application/json"
		corsDenied := requestOrigin == "https://foreign.example.invalid" && response.StatusCode == http.StatusForbidden &&
			response.Header.Get("Content-Type") == "text/plain; charset=utf-8" && string(data) == "identity.http.origin_denied\n"
		if readErr != nil || closeErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || (!jsonResponse && !corsDenied) {
			t.Fatal("revocation acceptance received an unbounded or unprotected response", path, response.StatusCode)
		}
		if path != "/v1/impersonation/start" && len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("revocation acceptance mutated an ordinary or child cookie")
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
		t.Fatal("revocation requires independent requester, administrator and target users")
	}

	requestID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("cannot generate revocation grant identity")
	}
	grantID := impersonation.GrantID(requestID)
	policy.selectGrant(originalApprover.Principal.UserID, target, grantID)
	scope, err := impersonation.NewScope([]string{"profile.read"})
	if err != nil {
		t.Fatal("cannot construct revocation grant scope")
	}
	reason, err := impersonation.NewReason(requestReasonText)
	if err != nil {
		t.Fatal("cannot construct revocation grant request reason")
	}
	prepared, err := native.PrepareRequest(ctx, impersonationpg.RequestInput{Authentication: requester, CommandID: requestID, Target: target, Scope: scope, Reason: reason, Duration: 10 * time.Minute, Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("real password/TOTP requester could not prepare revocation grant")
	}
	pending, err := native.Execute(ctx, prepared)
	if err != nil || pending.Outcome != identity.CommitOutcomeCommitted || pending.Feature == nil || pending.Feature.BeforeVersion != 0 || pending.Feature.AfterVersion != 1 || pending.Binding.RecordID != string(grantID) || pending.Binding.UserID != target || identity.UserID(pending.Binding.ActorID) != originalRequester.Principal.UserID || pending.Binding.TenantID != otpTenant {
		t.Fatal("revocation request did not commit exact pending grant metadata")
	}
	approvalID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("cannot generate independent revocation grant approval identity")
	}
	approvalReason, err := impersonation.NewReason(approvalReasonText)
	if err != nil {
		t.Fatal("cannot construct independent revocation grant approval reason")
	}
	approval, err := native.PrepareApproval(ctx, impersonationpg.ApproveInput{Authentication: approver, CommandID: approvalID, GrantID: grantID, ExpectedVersion: 1, Reason: approvalReason, Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("distinct real administrator could not prepare revocation grant approval")
	}
	approved, err := native.Execute(ctx, approval)
	if err != nil || approved.Outcome != identity.CommitOutcomeCommitted || approved.Feature == nil || approved.Feature.BeforeVersion != 1 || approved.Feature.AfterVersion != 2 || approved.Binding.RecordID != string(grantID) || approved.Binding.UserID != target || identity.UserID(approved.Binding.ActorID) != originalApprover.Principal.UserID || approved.Binding.TenantID != otpTenant {
		t.Fatal("revocation approval did not commit exact independent approved metadata")
	}

	response, data := invoke(http.MethodPost, "/v1/impersonation/start", map[string]any{"grantID": grantID, "expectedVersion": uint64(2)}, requesterCookies, requesterCSRF, origin, "reference-revoke-start-"+string(requestID))
	var started struct {
		Started          bool                  `json:"started"`
		CredentialIssued bool                  `json:"credentialIssued"`
		CommitOutcome    string                `json:"commitOutcome"`
		CommandID        identity.CommandID    `json:"commandID"`
		GrantID          impersonation.GrantID `json:"grantID"`
		ActorID          identity.ActorID      `json:"actorID"`
		TargetID         identity.UserID       `json:"targetID"`
		Error            string                `json:"error"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &started) != nil || !started.Started || !started.CredentialIssued || started.CommitOutcome != "committed" || started.CommandID == "" || started.GrantID != grantID || identity.UserID(started.ActorID) != originalRequester.Principal.UserID || started.TargetID != target || started.Error != "" {
		t.Fatal("HTTPS Start did not activate the exact approved revocation grant", response.StatusCode)
	}
	children := response.Cookies()
	if len(children) != 2 || len(response.Header.Values("Set-Cookie")) != 2 {
		t.Fatal("HTTPS Start did not issue exactly one child cookie pair")
	}
	var childBearer, childCSRF string
	for _, cookie := range children {
		if cookie.Value == "" || !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" || cookie.SameSite != http.SameSiteStrictMode {
			t.Fatal("HTTPS Start returned an unsafe child cookie")
		}
		switch cookie.Name {
		case impersonationhttp.ChildCookieName:
			if childBearer != "" || !cookie.HttpOnly {
				t.Fatal("HTTPS Start returned an invalid child bearer cookie")
			}
			childBearer = cookie.Value
		case impersonationhttp.ChildCSRFCookieName:
			if childCSRF != "" || cookie.HttpOnly {
				t.Fatal("HTTPS Start returned an invalid child synchronizer cookie")
			}
			childCSRF = cookie.Value
		default:
			t.Fatal("HTTPS Start mutated an ordinary cookie")
		}
	}
	if childBearer == "" || childCSRF == "" || childBearer == childCSRF || childBearer == requester.Bearer.Token() || childBearer == approver.Bearer.Token() || childCSRF == requesterCSRF || childCSRF == approverCSRF {
		t.Fatal("HTTPS Start failed to separate ordinary and child credentials")
	}
	secrets = append(secrets, childBearer, childCSRF)
	assertSecretFree(data)
	use := impersonationpg.UseInput{Tenant: otpTenant, Bearer: childBearer, Permission: "profile.read"}
	assertActive := func() {
		t.Helper()
		used, err := native.ValidateUse(ctx, use)
		if err != nil || used.TenantID != otpTenant || used.ActorID != originalRequester.Principal.UserID || used.TargetID != target || used.GrantID != grantID || used.GrantVersion != 3 || used.Permission != "profile.read" {
			t.Fatal("child did not retain exact live approved use before revocation")
		}
	}
	assertActive()
	provisionalID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("cannot generate direct revoke preparation identity")
	}
	revokeReason, err := impersonation.NewReason(revocationReasonText)
	if err != nil {
		t.Fatal("cannot construct exact revoke reason")
	}
	preparedRevoke, err := native.PrepareRevoke(ctx, impersonationpg.RevokeInput{
		Authentication: approver, CommandID: provisionalID, GrantID: grantID,
		ExpectedVersion: 3, Reason: revokeReason, Network: "127.0.0.1",
	})
	if err != nil {
		t.Fatal("Reference could not prepare an exact native revocation", err)
	}
	provisionalBinding, err := preparedRevoke.Binding()
	if err != nil || provisionalBinding.RecordID != string(grantID) || provisionalBinding.CommandID != provisionalID ||
		provisionalBinding.UserID != target || provisionalBinding.ActorID != identity.ActorID(originalApprover.Principal.UserID) {
		t.Fatal("direct revoke preparation lost the original actor or exact grant")
	}
	assertActive()
	body := map[string]any{"grantID": grantID, "expectedVersion": uint64(3), "reason": revocationReasonText}
	assertRejected := func(cookies []*http.Cookie, csrf string, status int, code string) {
		t.Helper()
		response, data := invoke(http.MethodPost, "/v1/impersonation/revoke", body, cookies, csrf, origin, "")
		var result map[string]json.RawMessage
		var failure struct {
			CommitOutcome string `json:"commitOutcome"`
			Error         string `json:"error"`
		}
		if response.StatusCode != status || json.Unmarshal(data, &result) != nil || json.Unmarshal(data, &failure) != nil || failure.Error != code || failure.CommitOutcome == "committed" || len(result) != 2 || result["commandID"] != nil || result["grant"] != nil {
			t.Fatal("revocation rejection exposed grant state or lost safe noncommitted metadata", response.StatusCode)
		}
	}
	assertRejected(requesterCookies, requesterCSRF, http.StatusForbidden, "denied")
	assertActive()
	assertRejected(approverCookies, requesterCSRF, http.StatusForbidden, "denied")
	assertActive()
	foreign, _ := invoke(http.MethodPost, "/v1/impersonation/revoke", body, approverCookies, approverCSRF, "https://foreign.example.invalid", "")
	if foreign.StatusCode != http.StatusForbidden {
		t.Fatal("foreign Origin did not reject revocation")
	}
	assertActive()

	response, data = invoke(http.MethodPost, "/v1/impersonation/revoke", body, approverCookies, approverCSRF, origin, "")
	var revoked struct {
		CommitOutcome string             `json:"commitOutcome"`
		CommandID     identity.CommandID `json:"commandID"`
		Grant         struct {
			GrantID impersonation.GrantID `json:"grantID"`
			Status  string                `json:"status"`
			Version uint64                `json:"version"`
		} `json:"grant"`
	}
	var fields map[string]json.RawMessage
	var grantFields map[string]json.RawMessage
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &revoked) != nil || json.Unmarshal(data, &fields) != nil || len(fields) != 3 || json.Unmarshal(fields["grant"], &grantFields) != nil || len(grantFields) != 3 || revoked.CommitOutcome != "committed" || revoked.Grant.GrantID != grantID || revoked.Grant.Status != "revoked" || revoked.Grant.Version != 4 || revoked.CommandID == requestID || revoked.CommandID == approvalID || revoked.CommandID == started.CommandID {
		t.Fatal("HTTPS revoke did not return exact safe committed terminal metadata", response.StatusCode)
	}
	if _, err := identity.ParseCommandID(string(revoked.CommandID)); err != nil {
		t.Fatal("HTTPS revoke did not return a valid distinct command identity")
	}
	if _, err := native.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("child retained online application authority immediately after HTTPS revoke")
	}
	// The trusted Go caller supplies the complete original correlation, not a
	// retry of the browser mutation or a metadata read under another permission.
	committedBinding := provisionalBinding
	committedBinding.CommandID, committedBinding.CorrelationID = revoked.CommandID, string(revoked.CommandID)
	policy.selectRecovery(revoked.CommandID)
	receipt, err := native.Recover(ctx, approver, committedBinding)
	if err != nil || receipt.Binding != committedBinding || receipt.Outcome != identity.CommitOutcomeCommitted ||
		receipt.Feature == nil || receipt.Feature.BeforeVersion != 3 || receipt.Feature.AfterVersion != revoked.Grant.Version {
		t.Fatal("Reference did not recover the exact original native revoke receipt", err)
	}
	if _, err := native.Recover(ctx, requester, committedBinding); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("another ordinary actor recovered the revocation receipt")
	}
	// This is a fresh versioned decision, not idempotent recovery: the same
	// stale body cannot replay success or reveal the terminal grant snapshot.
	assertRejected(approverCookies, approverCSRF, http.StatusConflict, "conflict")
	if _, err := native.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("stale revocation retry restored child application authority")
	}
	if !reflect.DeepEqual(readOriginal(requesterCookies), originalRequester) || !reflect.DeepEqual(readOriginal(approverCookies), originalApprover) {
		t.Fatal("HTTPS revocation or its stale retry changed an original administrator session")
	}
}

//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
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

func TestReferencePostgresImpersonationConfigurableQuorumHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, impersonationConfigurable: true,
	}, true)
}

func configureReferenceImpersonationConfigurable(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferenceImpersonation(t, c, origin)
	policy, err := impersonation.NewPolicyWithQuorum("reference-support-v1", c.OTP.RequestKeys.Policy.PolicyVersion, 2)
	if err != nil {
		t.Fatal(err)
	}
	c.Impersonation.Policy, c.Impersonation.Denial = policy, true
	c.HTTPImpersonation.AdminNamespace, c.HTTPImpersonation.AdminKey, c.HTTPImpersonation.Denied = "", [32]byte{}, nil
	c.HTTPImpersonationQuorum = &reference.HTTPImpersonationQuorumConfiguration{
		AdminNamespace: "reference-impersonation-configurable", AdminKey: [32]byte{0xd7},
		Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("unexpected configurable quorum administrative quota rejection")
			return ctx.Err()
		},
	}
}

type referenceImpersonationConfigurablePolicy struct {
	mu      sync.RWMutex
	actor   identity.UserID
	grantID impersonation.GrantID
}

func (p *referenceImpersonationConfigurablePolicy) selectGrant(actor identity.UserID, grantID impersonation.GrantID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.actor, p.grantID = actor, grantID
}

func (p *referenceImpersonationConfigurablePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action != "identity.impersonation.quorum" {
		return (referenceImpersonationPolicy{}).Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	r := c.Request
	if p.actor != "" && p.grantID != "" && c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == authorization.SubjectID(p.actor) && r.Resource.Type == "identity.impersonation.grant" && r.Resource.ID == authorization.ResourceID(p.grantID) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func proveReferenceImpersonationConfigurableHTTP(t *testing.T, ctx context.Context, native *reference.ImpersonationService, client *http.Client, base, origin string, policy *referenceImpersonationConfigurablePolicy, requesterCookies, firstCookies, secondCookies []*http.Cookie, requesterCSRF, firstCSRF, secondCSRF string, target identity.UserID) {
	t.Helper()
	if native == nil || client == nil || policy == nil || !strings.HasPrefix(base, "https://") {
		t.Fatal("configurable quorum requires the real native owner and TLS client")
	}
	ordinary := func(cookies []*http.Cookie, csrf string) impersonationpg.Authentication {
		t.Helper()
		var bearer string
		for _, cookie := range cookies {
			if cookie == nil || cookie.Name == impersonationhttp.ChildCookieName || cookie.Name == impersonationhttp.ChildCSRFCookieName {
				t.Fatal("configurable quorum requires an original ordinary cookie bundle")
			}
			if cookie.HttpOnly {
				if bearer != "" || !strings.HasPrefix(cookie.Name, "__Host-") {
					t.Fatal("ordinary bundle must contain one host credential")
				}
				bearer = cookie.Value
			}
		}
		if _, err := session.ParseToken(bearer); err != nil {
			t.Fatal("original ordinary credential unavailable")
		}
		csrfToken, err := session.ParseCSRFToken(csrf)
		if err != nil {
			t.Fatal("original ordinary synchronizer unavailable")
		}
		return impersonationpg.Authentication{Tenant: otpTenant, Bearer: authentication.NewBearerCredential(bearer), CSRF: csrfToken}
	}
	requester, first, second := ordinary(requesterCookies, requesterCSRF), ordinary(firstCookies, firstCSRF), ordinary(secondCookies, secondCSRF)
	secrets := []string{requester.Bearer.Token(), first.Bearer.Token(), second.Bearer.Token(), requesterCSRF, firstCSRF, secondCSRF, "synthetic configurable support request", "synthetic configurable independent approval"}
	assertSecretFree := func(data []byte) {
		t.Helper()
		for _, secret := range secrets {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("configurable quorum response disclosed credential or private reason material")
			}
		}
	}
	transport := *client
	transport.Jar = nil
	invoke := func(method, path string, body any, cookies []*http.Cookie, csrf, key string) (*http.Response, []byte) {
		t.Helper()
		var payload []byte
		if body != nil {
			var err error
			payload, err = json.Marshal(body)
			if err != nil {
				t.Fatal("encode configurable quorum request")
			}
			defer clear(payload)
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal("construct configurable quorum request")
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("configurable quorum HTTPS transport unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("configurable quorum response lost bounded credential-free JSON custody")
		}
		assertSecretFree(data)
		return response, data
	}
	readOriginal := func(cookies []*http.Cookie) sessionhttp.GetResponse {
		t.Helper()
		response, data := invoke(http.MethodGet, "/v1/session/get", nil, cookies, "", "")
		var result sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &result) != nil || !result.Authenticated || result.Session == nil || result.Principal == nil || result.Principal.TenantID != otpTenant || len(response.Cookies()) != 0 {
			t.Fatal("original ordinary actor session unavailable")
		}
		return result
	}
	parent, firstActor, secondActor := readOriginal(requesterCookies), readOriginal(firstCookies), readOriginal(secondCookies)
	if parent.Principal.UserID == firstActor.Principal.UserID || parent.Principal.UserID == secondActor.Principal.UserID || firstActor.Principal.UserID == secondActor.Principal.UserID || parent.Principal.UserID == target || firstActor.Principal.UserID == target || secondActor.Principal.UserID == target {
		t.Fatal("configurable quorum requires three distinct genuine actors and a separate target")
	}
	newCommand := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal("allocate independent configurable command")
		}
		return id
	}
	requestID := newCommand()
	grantID := impersonation.GrantID(requestID)
	policy.selectGrant(firstActor.Principal.UserID, grantID)
	scope, err := impersonation.NewScope([]string{"profile.read"})
	if err != nil {
		t.Fatal(err)
	}
	reason, err := impersonation.NewReason("synthetic configurable support request")
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := native.PrepareRequest(ctx, impersonationpg.RequestInput{Authentication: requester, CommandID: requestID, Target: target, Scope: scope, Reason: reason, Duration: 10 * time.Minute, Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine requester could not prepare configurable grant", err)
	}
	pending, err := native.Execute(ctx, prepared)
	if err != nil || pending.Outcome != identity.CommitOutcomeCommitted || pending.Feature == nil || pending.Feature.BeforeVersion != 0 || pending.Feature.AfterVersion != 1 || pending.Binding.RecordID != string(grantID) || pending.Binding.UserID != target || identity.UserID(pending.Binding.ActorID) != parent.Principal.UserID {
		t.Fatal("configurable request lost exact pending transition", err)
	}
	quorumPath := "/v1/impersonation/quorum?grantID=" + url.QueryEscape(string(grantID))
	assertQuorum := func(status impersonation.Status, actors []identity.UserID) []impersonationpg.QuorumApproval {
		t.Helper()
		response, data := invoke(http.MethodGet, quorumPath, nil, firstCookies, "", "")
		var result impersonationpg.QuorumResult
		var fields map[string]json.RawMessage
		if response.StatusCode != http.StatusOK || json.Unmarshal(data, &result) != nil || json.Unmarshal(data, &fields) != nil || len(fields) != 4 || result.GrantID != grantID || result.RequiredApprovals != 2 || result.Status != status || len(result.Approvals) != len(actors) || len(response.Cookies()) != 0 {
			t.Fatal("HTTPS quorum lost configured requirement, current status or independent decisions", response.StatusCode)
		}
		for _, name := range []string{"grantID", "requiredApprovals", "status", "approvals"} {
			if fields[name] == nil {
				t.Fatal("HTTPS quorum omitted safe required metadata")
			}
		}
		var decisions []map[string]json.RawMessage
		if json.Unmarshal(fields["approvals"], &decisions) != nil || len(decisions) != len(actors) {
			t.Fatal("HTTPS quorum returned malformed decision metadata")
		}
		for i, actor := range actors {
			if result.Approvals[i].ApproverID != actor || result.Approvals[i].DecidedAt.IsZero() || len(decisions[i]) != 2 || decisions[i]["approverID"] == nil || decisions[i]["decidedAt"] == nil {
				t.Fatal("HTTPS quorum lost ordered safe independent approval metadata")
			}
		}
		return result.Approvals
	}
	assertQuorum(impersonation.StatusPendingApproval, nil)
	response, _ := invoke(http.MethodGet, quorumPath, nil, requesterCookies, "", "")
	if response.StatusCode != http.StatusForbidden || len(response.Cookies()) != 0 {
		t.Fatal("requester inherited the independently scoped quorum read permission")
	}
	approve := func(actor impersonationpg.Authentication, user identity.UserID, before uint64) {
		t.Helper()
		reason, err := impersonation.NewReason("synthetic configurable independent approval")
		if err != nil {
			t.Fatal(err)
		}
		approval, err := native.PrepareApproval(ctx, impersonationpg.ApproveInput{Authentication: actor, CommandID: newCommand(), GrantID: grantID, ExpectedVersion: before, Reason: reason, Network: "127.0.0.1"})
		if err != nil {
			t.Fatal("genuine independent reviewer could not prepare configurable approval", err)
		}
		result, err := native.Execute(ctx, approval)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != before || result.Feature.AfterVersion != before+1 || result.Binding.RecordID != string(grantID) || result.Binding.UserID != target || identity.UserID(result.Binding.ActorID) != user {
			t.Fatal("independent approval lost exact configurable transition", err)
		}
	}
	approve(first, firstActor.Principal.UserID, 1)
	firstDecision := assertQuorum(impersonation.StatusPendingApproval, []identity.UserID{firstActor.Principal.UserID})
	response, data := invoke(http.MethodPost, "/v1/impersonation/start", map[string]any{"grantID": grantID, "expectedVersion": uint64(2)}, requesterCookies, requesterCSRF, "reference-configurable-partial-"+string(requestID))
	var partial struct {
		Started, CredentialIssued bool
		Error                     string
	}
	if response.StatusCode == http.StatusOK || json.Unmarshal(data, &partial) != nil || partial.Started || partial.CredentialIssued || partial.Error == "" || len(response.Cookies()) != 0 {
		t.Fatal("partial configurable approval started or transferred child authority")
	}
	if !reflect.DeepEqual(assertQuorum(impersonation.StatusPendingApproval, []identity.UserID{firstActor.Principal.UserID}), firstDecision) {
		t.Fatal("partial activation changed the first independent approval")
	}
	approve(second, secondActor.Principal.UserID, 2)
	actors := []identity.UserID{firstActor.Principal.UserID, secondActor.Principal.UserID}
	approvals := assertQuorum(impersonation.StatusApproved, actors)
	if approvals[0] != firstDecision[0] {
		t.Fatal("second independent approval replaced the first decision")
	}
	body := map[string]any{"grantID": grantID, "expectedVersion": uint64(3)}
	key := "reference-configurable-start-" + string(requestID)
	response, data = invoke(http.MethodPost, "/v1/impersonation/start", body, requesterCookies, requesterCSRF, key)
	type startMetadata struct {
		Started, CredentialIssued bool
		CommitOutcome             string
		CommandID                 identity.CommandID
		GrantID                   impersonation.GrantID
		ActorID                   identity.ActorID
		TargetID                  identity.UserID
		Error                     string
	}
	var started startMetadata
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &started) != nil || !started.Started || !started.CredentialIssued || started.CommitOutcome != "committed" || started.CommandID == "" || started.GrantID != grantID || identity.UserID(started.ActorID) != parent.Principal.UserID || started.TargetID != target || started.Error != "" {
		t.Fatal("approved-v3 HTTPS activation lost exact configurable lineage", response.StatusCode)
	}
	childCookies := response.Cookies()
	children := make(map[string]*http.Cookie, 2)
	if len(childCookies) != 2 || len(response.Header.Values("Set-Cookie")) != 2 {
		t.Fatal("first configurable Start must transfer exactly one paired child credential")
	}
	for _, cookie := range childCookies {
		if cookie.Name != impersonationhttp.ChildCookieName && cookie.Name != impersonationhttp.ChildCSRFCookieName || children[cookie.Name] != nil || cookie.Value == "" || cookie.Path != "/" || cookie.Domain != "" || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 900 || cookie.HttpOnly != (cookie.Name == impersonationhttp.ChildCookieName) {
			t.Fatal("configurable child transfer changed the exact isolated cookie pair")
		}
		children[cookie.Name] = cookie
	}
	childBearer, childCSRF := children[impersonationhttp.ChildCookieName].Value, children[impersonationhttp.ChildCSRFCookieName].Value
	if childBearer == childCSRF {
		t.Fatal("configurable child credential reused its synchronizer")
	}
	secrets = append(secrets, childBearer, childCSRF)
	assertSecretFree(data)
	use := impersonationpg.UseInput{Tenant: otpTenant, Bearer: childBearer, Permission: "profile.read"}
	used, err := native.ValidateUse(ctx, use)
	if err != nil || used.ActorID != parent.Principal.UserID || used.TargetID != target || used.GrantID != grantID || used.GrantVersion != 4 || used.Permission != "profile.read" {
		t.Fatal("configured child-v4 failed actual native application use", err)
	}
	if !reflect.DeepEqual(assertQuorum(impersonation.StatusActive, actors), approvals) {
		t.Fatal("active quorum projection changed independent approvals")
	}
	response, data = invoke(http.MethodPost, "/v1/impersonation/start", body, requesterCookies, requesterCSRF, key)
	var repeated startMetadata
	expected := started
	expected.CredentialIssued = false
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &repeated) != nil || repeated != expected || len(response.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("same-key configurable retry transferred credentials or changed retained metadata")
	}
	combined := append(append([]*http.Cookie(nil), requesterCookies...), childCookies...)
	response, data = invoke(http.MethodPost, "/v1/impersonation/stop", struct{}{}, combined, childCSRF, "")
	var stopped struct {
		Stopped, ParentResumed bool
		CommitOutcome          string
		CommandID              identity.CommandID
		Error                  string
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &stopped) != nil || !stopped.Stopped || !stopped.ParentResumed || stopped.CommitOutcome != "committed" || stopped.CommandID == "" || stopped.Error != "" || len(response.Header.Values("Set-Cookie")) != 2 {
		t.Fatal("configured child-v4 self-Stop failed exact parent resumption", response.StatusCode)
	}
	for _, cookie := range response.Cookies() {
		if children[cookie.Name] == nil || cookie.Value != "" || cookie.MaxAge != -1 || cookie.Path != "/" || cookie.Domain != "" || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.HttpOnly != (cookie.Name == impersonationhttp.ChildCookieName) || !cookie.Expires.Equal(time.Unix(1, 0).UTC()) {
			t.Fatal("configurable Stop changed ordinary cookies or failed exact child deletion")
		}
		delete(children, cookie.Name)
	}
	if len(children) != 0 {
		t.Fatal("configurable Stop did not clear both distinct child cookies")
	}
	if _, err := native.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("stopped configured child retained application authority", err)
	}
	if !reflect.DeepEqual(assertQuorum(impersonation.StatusStopped, actors), approvals) || !reflect.DeepEqual(readOriginal(requesterCookies), parent) || !reflect.DeepEqual(readOriginal(firstCookies), firstActor) || !reflect.DeepEqual(readOriginal(secondCookies), secondActor) {
		t.Fatal("terminal quorum or Stop changed approval lineage or an original ordinary session")
	}
}

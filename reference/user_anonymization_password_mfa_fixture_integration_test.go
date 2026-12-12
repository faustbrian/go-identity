//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
)

type referencePasswordMFAAnonymizationOrigin struct {
	command   identity.CommandID
	challenge identity.CommandID
	expires   time.Time
	recovery  password.SigninRecoveryRequest
}

// The target already owns a genuinely enrolled factor. Each origin below is a
// new primary password attempt; no factor proof or completion is manufactured.
func prepareReferencePasswordMFAAnonymizationOrigins(t *testing.T, ctx context.Context, client *http.Client, base, origin, callback, rawPassword, identifier string, count int) []referencePasswordMFAAnonymizationOrigin {
	t.Helper()
	if count < 0 || count > 2 || ctx == nil || client == nil || rawPassword == "" || identifier == "" {
		t.Fatal("password MFA origin fixture inputs are unavailable or unbounded")
	}
	originURL, err := url.Parse(origin)
	if err != nil || originURL.Scheme != "https" || originURL.Host == "" {
		t.Fatal("password MFA origin fixture requires the configured HTTPS host")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// Each primary starts without another browser's cookies. Keep the fixture's
	// TLS transport, but never let a shared jar or redirect add authentication.
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	invoke := func(path string, input, output any, cookies []*http.Cookie) *http.Response {
		t.Helper()
		wire, err := json.Marshal(input)
		if err != nil {
			t.Fatal("password MFA origin request could not be encoded")
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal("password MFA origin request could not be constructed")
		}
		request.Host = originURL.Host
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := browser.Do(request)
		if err != nil {
			t.Fatal("password MFA origin HTTP transport unavailable")
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		defer clear(data)
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("password MFA origin response was not bounded and noncacheable")
		}
		if bytes.Contains(data, []byte(rawPassword)) || bytes.Contains(data, []byte(identifier)) {
			t.Fatal("password MFA origin response disclosed a supplied credential or identifier")
		}
		for _, cookie := range response.Cookies() {
			if cookie.Value != "" && bytes.Contains(data, []byte(cookie.Value)) {
				t.Fatal("password MFA origin response disclosed cookie custody")
			}
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if decoder.Decode(output) != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("password MFA origin response did not match its complete credential-free projection", response.StatusCode)
		}
		return response
	}

	origins := make([]referencePasswordMFAAnonymizationOrigin, 0, count)
	seenFlows := make(map[identity.PreAuthTransactionID]bool, count)
	seenCommands := make(map[identity.CommandID]bool, count*2)
	seenChallenges := make(map[identity.CommandID]bool, count)
	for range count {
		var flow sessionhttp.PreAuthResponse
		response := invoke("/v1/session/preauth-issue", map[string]string{"method": "password"}, &flow, nil)
		if response.StatusCode != http.StatusOK || !flow.Issued || flow.CommitOutcome != "committed" || flow.Error != "" ||
			flow.FlowID == "" || flow.CommandID == "" || flow.IssuedAt.IsZero() || !flow.ExpiresAt.After(flow.IssuedAt) ||
			seenFlows[flow.FlowID] || seenCommands[flow.CommandID] || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-MFA-Token") != "" {
			t.Fatal("password MFA origin did not obtain an independent committed original flow", response.StatusCode)
		}
		if _, err := identity.ParseCommandID(string(flow.CommandID)); err != nil {
			t.Fatal("password MFA original initiation command is invalid")
		}
		if _, err := identity.ParsePreAuthTransactionID(string(flow.FlowID)); err != nil {
			t.Fatal("password MFA original flow is invalid")
		}
		seenFlows[flow.FlowID], seenCommands[flow.CommandID] = true, true
		cookies := response.Cookies()
		var flowCookie *http.Cookie
		deviceCookie := false
		for _, cookie := range cookies {
			if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.Value == "" {
				t.Fatal("password MFA original browser cookie custody is invalid")
			}
			switch cookie.Name {
			case "__Host-identity_flow":
				if flowCookie != nil {
					t.Fatal("password MFA original flow cookie is ambiguous")
				}
				flowCookie = cookie
			case "__Host-identity_device":
				if deviceCookie {
					t.Fatal("password MFA original device cookie is ambiguous")
				}
				deviceCookie = true
			default:
				t.Fatal("password MFA initiation delivered an unexpected ordinary cookie")
			}
		}
		if len(cookies) != 2 || flowCookie == nil || !deviceCookie {
			t.Fatal("password MFA original browser flow/device custody is missing")
		}

		var primary passwordhttp.SigninResponse
		response = invoke("/v1/password/signin", map[string]any{
			"flowID": flow.FlowID, "identifier": identifier, "password": rawPassword, "callbackURL": callback,
		}, &primary, cookies)
		childDelivered := response.Header.Get("X-MFA-Token") != ""
		response.Header.Del("X-MFA-Token")
		if response.StatusCode != http.StatusOK || !primary.ChallengeRequired || primary.SignedIn || primary.CommitOutcome != "committed" ||
			primary.Error != "" || primary.SessionID != "" || primary.CommandID == "" || primary.ChallengeID == "" || primary.ChallengeMethod != "totp" ||
			!childDelivered || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" ||
			seenCommands[primary.CommandID] || seenChallenges[primary.ChallengeID] {
			t.Fatal("password MFA origin did not commit a fresh challenge-only primary", response.StatusCode)
		}
		expires, err := time.Parse(time.RFC3339, primary.ChallengeExpiresAt)
		if err != nil || expires.IsZero() || !expires.After(flow.IssuedAt) {
			t.Fatal("password MFA origin challenge expiry is unavailable")
		}
		if _, err := identity.ParseCommandID(string(primary.ChallengeID)); err != nil {
			t.Fatal("password MFA original challenge identifier is invalid")
		}
		q := primary.Recovery
		if q == nil || q.CommandID != primary.CommandID || q.FlowID != flow.FlowID || q.TenantID != otpTenant ||
			q.ActorID != "AAAAAAAAAAAAAAAAAAAAAw" || q.ActorKind != authorization.SubjectServiceAccount {
			t.Fatal("password MFA primary lost the fixture's original authorized recovery correlation")
		}
		query := identity.RecoveryQuery{
			TenantID: q.TenantID, CommandID: q.CommandID, AnonymousFlowID: string(q.FlowID),
			ActorID: q.ActorID, ActorKind: q.ActorKind, OperationID: "identity.password.signin",
		}
		recovery, err := password.NewSigninRecovery(query, q.FlowID)
		if err != nil {
			t.Fatal("password MFA original recovery selector is invalid")
		}
		caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: authorization.TenantID(q.TenantID), Subject: authorization.Subject{Kind: q.ActorKind, ID: authorization.SubjectID(q.ActorID)},
			Action: "identity.password.signin", Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(q.FlowID)},
			Environment: authorization.Environment{Time: time.Now().UTC()},
		}}
		request := password.SigninRecoveryRequest{
			Recovery: recovery, Cookie: auth.NewBearerCredential(flowCookie.Value), Caller: caller, Origin: origin, Network: "127.0.0.1",
		}
		// SigninRecoveryRequest permits omitted device metadata. Native recovery
		// checks the original flow-cookie digest and current disclosure policy;
		// the HTTP-only signed device cookie is neither decoded nor fabricated.
		if request.Validate() != nil {
			t.Fatal("password MFA original browser-bound native recovery request is invalid")
		}
		seenCommands[primary.CommandID], seenChallenges[primary.ChallengeID] = true, true
		origins = append(origins, referencePasswordMFAAnonymizationOrigin{
			command: primary.CommandID, challenge: primary.ChallengeID, expires: expires, recovery: request,
		})
	}
	return origins
}

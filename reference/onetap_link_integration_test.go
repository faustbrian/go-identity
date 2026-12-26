//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferencePostgresOneTapLinkHTTP proves the signed-in explicit link over
// HTTPS through the composed graph: a password-signed-in user starts a link
// flow with their session and synchronizer token, the callback links a new
// provider subject to them without issuing any cookie, a replay reports the
// same commit, and an anonymous One Tap sign-in with that subject then signs
// in as the same user. A callback without the token and an anonymous flow
// driven into the link callback are refused.
func TestReferencePostgresOneTapLinkHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oneTapAssertion: true, oneTapLink: &referenceOneTapLinkFixture{}}, true)
}

type referenceOneTapLinkFixture struct{}

// referenceOneTapLinkPolicy additionally admits a signed-in user to start and
// complete their own One Tap link: the request admission, their own user
// resource and the original flow. Everything else is the popup policy.
type referenceOneTapLinkPolicy struct{}

func (referenceOneTapLinkPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Tenant == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID != "" &&
		(r.Action == "identity.oauth.onetap-start" || r.Action == "identity.oauth.onetap-callback") {
		admission := r.Resource.Type == "identity.request-admission" && r.Resource.ID == authorization.ResourceID(r.Action)
		own := r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(r.Subject.ID)
		flow := r.Resource.Type == "identity.anonymous-flow" && r.Resource.ID != ""
		if admission || own || flow {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceOneTapPopupPolicy{}).Decide(ctx, c)
}

func (*referenceOneTapLinkFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.OneTap == nil || c.Session == nil {
		t.Fatal("link fixture needs the One Tap assertion graph")
	}
	c.OneTap.Link = &reference.OneTapLinkConfiguration{ConfigurationID: "reference-onetap-link", CSRFKeys: c.Session.CSRFKeys}
}

const referenceOneTapLinkSubject = "reference-onetap-link-subject"

func (*referenceOneTapLinkFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, baseClient *http.Client, endpoint, origin string, signing *rsa.PrivateKey, user identity.UserID, signedIn []*http.Cookie, csrf string) {
	t.Helper()
	client := *baseClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(path string, body any, key, token string, cookies ...*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if token != "" {
			request.Header.Set("X-CSRF-Token", token)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("link response lost bounded no-store delivery")
		}
		return response, payload
	}
	sessionName := ""
	if cookie, err := c.Session.Native.Cookie.DeletionAttributes(); err == nil {
		sessionName = cookie.Name
	}
	var session *http.Cookie
	for _, cookie := range signedIn {
		if cookie.Name == sessionName {
			session = cookie
		}
	}
	if session == nil || csrf == "" {
		t.Fatal("link journey has no signed-in session and token")
	}
	preauth, _ := call("/v1/session/preauth-issue", map[string]string{"method": "password"}, "", "")
	var device *http.Cookie
	for _, cookie := range preauth.Cookies() {
		if cookie.Name == "__Host-identity_device" {
			device = cookie
		}
	}
	if preauth.StatusCode != http.StatusOK || device == nil {
		t.Fatal("link journey did not acquire its browser device", preauth.StatusCode)
	}
	issuer := c.OneTap.Start.Provider.Profile().Issuer
	startBody := map[string]any{"button": map[string]string{"type": "standard", "theme": "outline", "size": "large"}}
	start := func(key, token string, cookies ...*http.Cookie) (referenceOneTapPopupStart, *http.Cookie) {
		t.Helper()
		started, payload := call("/v1/oauth/onetap-start", startBody, key, token, cookies...)
		var flow referenceOneTapPopupStart
		if started.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || len(started.Cookies()) != 1 {
			t.Fatal("One Tap start did not issue a flow", key, started.StatusCode, string(payload))
		}
		return flow, started.Cookies()[0]
	}
	google := &http.Cookie{Name: "g_csrf_token", Value: "reference-neutral-link-csrf", Path: "/", Secure: true}
	callbackBody := func(flow referenceOneTapPopupStart, subject string) map[string]string {
		return map[string]string{"flowId": flow.FlowID, "credential": referenceOneTapCredentialForSubject(t, signing, flow, issuer, subject), "g_csrf_token": google.Value, "client_id": flow.ClientID}
	}
	sessions := func() int {
		t.Helper()
		var n int
		query := `SELECT count(*) FROM ` + c.Session.Native.Execution.Repository.Schema + `.session_issuances WHERE tenant_id=$1 AND purpose='identity.oauth.onetap-callback' AND user_id=$2`
		if err := deps.PostgreSQL.Raw().QueryRow(ctx, query, string(c.OneTap.Start.TenantID), string(user)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := sessions()

	// Link mode is explicit: the token without a session is refused, never
	// signed in.
	if refused, _ := call("/v1/oauth/onetap-start", startBody, "reference-onetap-link-no-session", csrf, device); refused.StatusCode != http.StatusForbidden || len(refused.Cookies()) != 0 {
		t.Fatal("link start without a session was not refused", refused.StatusCode)
	}
	flow, flowCookie := start("reference-onetap-link-start", csrf, device, session)
	body := callbackBody(flow, referenceOneTapLinkSubject)
	// Without the token the session cookie is ignored: the callback is a
	// sign-in, which a link flow cannot satisfy, and nothing is linked.
	if refused, _ := call("/v1/oauth/onetap-callback", body, "", "", device, flowCookie, google, session); refused.StatusCode == http.StatusOK || len(refused.Cookies()) != 0 {
		t.Fatal("link flow completed as a sign-in", refused.StatusCode)
	}
	linked, payload := call("/v1/oauth/onetap-callback", body, "", csrf, device, flowCookie, google, session)
	var answer struct {
		Status, CommitOutcome string
		CommandID             identity.CommandID
	}
	if linked.StatusCode != http.StatusOK || json.Unmarshal(payload, &answer) != nil || answer.Status != "linked" || answer.CommitOutcome != "committed" || answer.CommandID == "" || len(linked.Cookies()) != 0 {
		t.Fatal("signed-in link did not commit without cookies", linked.StatusCode, string(payload))
	}
	replayed, payload := call("/v1/oauth/onetap-callback", body, "", csrf, device, flowCookie, google, session)
	var again struct {
		CommandID identity.CommandID
	}
	if replayed.StatusCode != http.StatusOK || json.Unmarshal(payload, &again) != nil || again.CommandID != answer.CommandID || len(replayed.Cookies()) != 0 {
		t.Fatal("a retried committed link was not recovered as linked", replayed.StatusCode, string(payload))
	}
	if sessions() != before {
		t.Fatal("link issued a session")
	}

	// The anonymous sign-in flow cannot be redeemed as a link.
	anonymous, anonymousCookie := start("reference-onetap-link-anonymous", "", device)
	if refused, _ := call("/v1/oauth/onetap-callback", callbackBody(anonymous, referenceOneTapLinkSubject+"-other"), "", csrf, device, anonymousCookie, google, session); refused.StatusCode == http.StatusOK || len(refused.Cookies()) != 0 {
		t.Fatal("anonymous sign-in flow was redeemed as a link", refused.StatusCode)
	}

	// The linked subject now signs in as the same user. The browser still
	// holds its session cookie, but without the token both requests stay a
	// sign-in.
	signin, signinCookie := start("reference-onetap-link-signin", "", device, session)
	if signed, payload := call("/v1/oauth/onetap-callback", callbackBody(signin, referenceOneTapLinkSubject), "", "", device, signinCookie, google, session); signed.StatusCode != http.StatusOK || len(signed.Cookies()) == 0 {
		t.Fatal("linked subject did not sign in with a stale session cookie present", signed.StatusCode, string(payload))
	}
	if sessions() != before+1 {
		t.Fatal("linked subject did not sign in as the linking user", before, sessions())
	}
}

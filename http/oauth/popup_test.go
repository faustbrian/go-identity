package oauthhttp_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

var (
	popupSecret     = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	popupChannel    = oauth.PopupChannel(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	popupCommitment = func() string {
		sum := sha256.Sum256([]byte(strings.Repeat("s", 32)))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}()
)

// popupSource attributes every signin callback as a popup transaction.
type popupSource struct{ *signinCallbackProbe }

func (p popupSource) SigninCallbackRateSource(ctx context.Context, r oauth.SigninCallbackRequest) (oauth.CallbackRateContext, error) {
	out, err := p.signinCallbackProbe.SigninCallbackRateSource(ctx, r)
	out.Popup = true
	return out, err
}

// popupOwner stops at the native popup boundary; native integration proves
// sealing, the acknowledgement check and the durable session effects.
type popupOwner struct {
	callback      oauth.PopupCallbackResult
	callbackErr   error
	complete      oauth.SigninCallbackResult
	completeErr   error
	callbacks     int
	completes     int
	lastCallback  oauth.PopupCallbackRequest
	lastComplete  oauth.PopupCompleteRequest
	unboundedCall bool
}

func (o *popupOwner) PopupCallback(ctx context.Context, r oauth.PopupCallbackRequest) (oauth.PopupCallbackResult, error) {
	o.callbacks++
	o.lastCallback = r
	if _, ok := ctx.Deadline(); !ok {
		o.unboundedCall = true
	}
	return o.callback, o.callbackErr
}

func (o *popupOwner) PopupComplete(ctx context.Context, r oauth.PopupCompleteRequest) (oauth.SigninCallbackResult, error) {
	o.completes++
	o.lastComplete = r
	if _, ok := ctx.Deadline(); !ok {
		o.unboundedCall = true
	}
	return o.complete, o.completeErr
}

func popupCallbackFixture(t *testing.T) (oauthhttp.Config, *popupOwner, *signinCallbackProbe, *http.Request) {
	t.Helper()
	c, _, signin, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	owner := &popupOwner{callback: oauth.PopupCallbackResult{Channel: popupChannel, Result: "c2VhbGVkLXJlc3VsdA", TargetOrigin: "https://app.example"}}
	c.Signin.Source = popupSource{signin}
	c.Signin.Popup = owner
	return c, owner, signin, r
}

func serveCallback(t *testing.T, c oauthhttp.Config, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := oauthhttp.NewCallbackHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var popupPageData = regexp.MustCompile(`<script type="application/json" id="identity-popup-result">([^<]*)</script><script>([^<]*)</script>`)

func TestPopupCallbackRendersSealedResultPageWithoutCredentials(t *testing.T) {
	c, owner, signin, r := popupCallbackFixture(t)
	raw := r.URL.RawQuery
	w := serveCallback(t, c, r)
	if w.Code != http.StatusOK || owner.callbacks != 1 || signin.callbacks != 0 || owner.unboundedCall {
		t.Fatal("popup callback did not answer with its page", w.Code, w.Body.String())
	}
	if owner.lastCallback.Raw != raw || owner.lastCallback.Signin.FlowCookie.Token() != strings.Repeat("B", 42)+"A" || owner.lastCallback.Signin.Origin != "https://app.example" {
		t.Fatal("popup callback lost the raw query or original browser custody")
	}
	requireNoSigninCredentials(t, w)
	h := w.Header()
	if h.Get("Location") != "" || h.Get("Cache-Control") != "no-store" || h.Get("Referrer-Policy") != "no-referrer" || !strings.HasPrefix(h.Get("Content-Type"), "text/html") {
		t.Fatal("popup page headers", h)
	}
	if strings.Contains(w.Body.String(), "original-provider-code") {
		t.Fatal("popup page carries the provider code")
	}
	match := popupPageData.FindStringSubmatch(w.Body.String())
	if match == nil {
		t.Fatal("popup page shape", w.Body.String())
	}
	sum := sha256.Sum256([]byte(match[2]))
	csp := h.Get("Content-Security-Policy")
	if csp != "default-src 'none'; script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" {
		t.Fatal("CSP does not admit exactly the page script", csp)
	}
	if !strings.Contains(match[2], "window.opener.postMessage(p,t);s=true") || strings.Contains(match[2], `"*"`) || strings.Contains(match[2], "'*'") {
		t.Fatal("page script does not target exactly the configured origin")
	}
	if post, fallback := strings.Index(match[2], "postMessage(p,t)"), strings.Index(match[2], "if(!s){try{const b=new BroadcastChannel"); post < 0 || fallback < post {
		t.Fatal("BroadcastChannel is not only the fallback when postMessage is unavailable")
	}
	var data map[string]string
	if err := json.Unmarshal([]byte(match[1]), &data); err != nil || len(data) != 3 || data["channel"] != string(popupChannel) || data["result"] != "c2VhbGVkLXJlc3VsdA" || data["targetOrigin"] != "https://app.example" {
		t.Fatal("popup page data", match[1])
	}
}

func TestPopupCallbackDenialCarriesOnlyTheClosedCode(t *testing.T) {
	c, owner, _, r := popupCallbackFixture(t)
	owner.callback = oauth.PopupCallbackResult{Channel: popupChannel, Denied: true, TargetOrigin: "https://app.example"}
	w := serveCallback(t, c, r)
	match := popupPageData.FindStringSubmatch(w.Body.String())
	if w.Code != http.StatusOK || match == nil {
		t.Fatal("denied popup page", w.Code, w.Body.String())
	}
	var data map[string]string
	if err := json.Unmarshal([]byte(match[1]), &data); err != nil || len(data) != 3 || data["error"] != "denied" || data["result"] != "" {
		t.Fatal("denied popup page carries more than the closed code", match[1])
	}
}

func TestPopupCallbackRefusesWhatItCannotDeliver(t *testing.T) {
	for name, change := range map[string]func(*oauthhttp.Config, *popupOwner){
		"popup not configured":  func(c *oauthhttp.Config, _ *popupOwner) { c.Signin.Popup = nil },
		"native refusal":        func(_ *oauthhttp.Config, o *popupOwner) { o.callbackErr = identity.ForbiddenError{} },
		"another target origin": func(_ *oauthhttp.Config, o *popupOwner) { o.callback.TargetOrigin = "https://evil.example" },
		"malformed channel":     func(_ *oauthhttp.Config, o *popupOwner) { o.callback.Channel = "short" },
		"result and denial":     func(_ *oauthhttp.Config, o *popupOwner) { o.callback.Denied = true },
		"neither":               func(_ *oauthhttp.Config, o *popupOwner) { o.callback.Result = "" },
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, signin, r := popupCallbackFixture(t)
			change(&c, owner)
			w := serveCallback(t, c, r)
			requireNoSigninCredentials(t, w)
			if w.Code == http.StatusOK || signin.callbacks != 0 || strings.Contains(w.Body.String(), "identity-popup-result") {
				t.Fatal("undeliverable popup result rendered", w.Code, w.Body.String())
			}
		})
	}
}

func TestPopupCallbackOnClosedTransactionIsReplayed(t *testing.T) {
	c, owner, _, r := popupCallbackFixture(t)
	owner.callbackErr = oauth.PopupReplayedError{}
	w := serveCallback(t, c, r)
	requireNoSigninCredentials(t, w)
	var body struct{ Error string }
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "replayed" {
		t.Fatal("closed popup transaction not answered as replayed", w.Code, w.Body.String())
	}
}

func TestRedirectCallbackIgnoresPopupOwner(t *testing.T) {
	c, _, signin, _, r, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	owner := &popupOwner{}
	c.Signin.Popup = owner
	_ = serveCallback(t, c, r)
	if owner.callbacks != 0 || signin.callbacks != 1 {
		t.Fatal("a redirect transaction reached the popup owner")
	}
}

func TestSigninStartPopupModeBindsCommitmentAndReturnsChannel(t *testing.T) {
	c, probe, _, device, _ := signinStartFixture(t)
	c.PopupMode = true
	probe.result.Channel = popupChannel
	body := strings.TrimSuffix(signinStartBody, "}") + `,"mode":"popup","popupCommitment":"` + popupCommitment + `"}`
	w := serveSigninStart(t, c, signinStartRequest(body, device))
	if w.Code != http.StatusOK || probe.calls != 1 {
		t.Fatal("popup start refused", w.Code, w.Body.String())
	}
	if got := base64.RawURLEncoding.EncodeToString(probe.last.Popup[:]); got != popupCommitment || probe.last.TokenMode {
		t.Fatal("popup start lost its commitment")
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out["channel"] != string(popupChannel) || out["redirectURI"] == "" || len(out) != 4 {
		t.Fatal("popup start projection", w.Body.String())
	}
}

func TestSigninStartPopupModeRefusals(t *testing.T) {
	suffix := func(members string) string { return strings.TrimSuffix(signinStartBody, "}") + members + "}" }
	for name, test := range map[string]struct {
		popupMode bool
		body      string
		channel   oauth.PopupChannel
	}{
		"popup not selected":         {false, suffix(`,"mode":"popup","popupCommitment":"` + popupCommitment + `"`), popupChannel},
		"missing commitment":         {true, suffix(`,"mode":"popup"`), popupChannel},
		"null commitment":            {true, suffix(`,"mode":"popup","popupCommitment":null`), popupChannel},
		"padded commitment":          {true, suffix(`,"mode":"popup","popupCommitment":"` + popupCommitment + `="`), popupChannel},
		"zero commitment":            {true, suffix(`,"mode":"popup","popupCommitment":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `"`), popupChannel},
		"commitment without mode":    {true, suffix(`,"popupCommitment":"` + popupCommitment + `"`), ""},
		"commitment with token mode": {true, suffix(`,"mode":"token","popupCommitment":"` + popupCommitment + `"`), ""},
		"native omitted channel":     {true, suffix(`,"mode":"popup","popupCommitment":"` + popupCommitment + `"`), ""},
		"redirect returned channel":  {true, signinStartBody, popupChannel},
	} {
		t.Run(name, func(t *testing.T) {
			c, probe, _, device, _ := signinStartFixture(t)
			c.PopupMode, c.TokenMode = test.popupMode, true
			probe.result.Channel = test.channel
			w := serveSigninStart(t, c, signinStartRequest(test.body, device))
			if w.Code == http.StatusOK {
				t.Fatal("popup start accepted", w.Body.String())
			}
		})
	}
}

func popupCompleteFixture(t *testing.T) (oauthhttp.PopupCompleteConfig, oauthhttp.Config, *popupOwner, *http.Request) {
	t.Helper()
	c, _, _, _, callback, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	start, _, _, _, _ := signinStartFixture(t)
	c.Rate = start.Rate
	owner := &popupOwner{}
	config := oauthhttp.PopupCompleteConfig{Network: c.Network, Provider: c.Provider, Popup: owner, Rate: c.Rate, Cookie: c.Cookie, FlowCookie: c.Signin.FlowCookie, Device: c.Signin.Device, CSRFCookie: c.Signin.CSRFCookie, Origin: c.Origin, CallbackAllowlist: c.CallbackAllowlist, Audience: c.Signin.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration}
	r := popupCompleteRequest(t, callback, `{"channel":"`+string(popupChannel)+`","result":"c2VhbGVk","acknowledgement":"`+popupSecret+`"}`)
	return config, c, owner, r
}

func popupCompleteRequest(t *testing.T, callback *http.Request, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://app.example/v1/oauth/popup-complete", strings.NewReader(body))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	for _, cookie := range callback.Cookies() {
		if cookie.Name != "__Host-identity_session" {
			r.AddCookie(cookie)
		}
	}
	return r
}

func servePopupComplete(t *testing.T, c oauthhttp.PopupCompleteConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := oauthhttp.NewPopupCompleteHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPopupCompleteDeliversFreshCommitOnce(t *testing.T) {
	c, callbackConfig, owner, r := popupCompleteFixture(t)
	result, _, _ := signinDeliveryResult(t, callbackConfig, session.BrowserSession)
	owner.complete = result
	w := servePopupComplete(t, c, r)
	if w.Code != http.StatusOK || owner.completes != 1 || owner.unboundedCall || strings.TrimSpace(w.Body.String()) != `{"status":"signed_in"}` {
		t.Fatal("fresh popup signin was not delivered", w.Code, w.Body.String())
	}
	got := owner.lastComplete
	ack, _ := oauth.ParsePopupAcknowledgement(popupSecret)
	if got.Channel != popupChannel || got.Result != "c2VhbGVk" || got.Acknowledgement.Commitment() != ack.Commitment() || got.Provider != "configured" || got.TenantID != "tenant" || got.Origin != "https://app.example" || got.Network != "192.0.2.1" || got.FlowCookie.Token() != strings.Repeat("B", 42)+"A" {
		t.Fatal("popup-complete lost its request scope")
	}
	if len(w.Result().Cookies()) != 2 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" {
		t.Fatal("popup-complete did not emit exactly the session and synchronizer cookies")
	}
	w = servePopupComplete(t, c, r.Clone(t.Context()))
	requireNoSigninCredentials(t, w)
	if w.Code == http.StatusOK {
		t.Fatal("consumed native result delivered again")
	}
}

func TestPopupCompleteProjectsRefusals(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"replayed", oauth.PopupReplayedError{}, http.StatusConflict, "replayed"},
		{"wrong acknowledgement", identity.ForbiddenError{}, http.StatusForbidden, "denied"},
		{"unknown outcome", identityhttp.ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
		{"unclassified native error", &oauth.Error{}, http.StatusServiceUnavailable, "unavailable"},
		{"invalid", identity.InvalidInputError{Field: "oauth_popup_complete"}, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, _, owner, r := popupCompleteFixture(t)
			owner.completeErr = test.err
			w := servePopupComplete(t, c, r)
			requireNoSigninCredentials(t, w)
			var body struct{ Error string }
			if w.Code != test.status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != test.code {
				t.Fatal("unexpected refusal projection", w.Code, w.Body.String())
			}
		})
	}
}

func TestPopupCompleteAnswersHistoricalResultsAsReplayed(t *testing.T) {
	c, callbackConfig, owner, r := popupCompleteFixture(t)
	result, _, _ := signinDeliveryResult(t, callbackConfig, session.BrowserSession)
	result.Session.Replayed = true
	owner.complete = result
	w := servePopupComplete(t, c, r)
	requireNoSigninCredentials(t, w)
	var body struct{ Error string }
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "replayed" {
		t.Fatal("historical popup result not answered as replayed", w.Code, w.Body.String())
	}
}

func TestPopupCompleteRequiresClosedRequest(t *testing.T) {
	body := func(channel, result, ack string, extra string) string {
		return `{"channel":"` + channel + `","result":"` + result + `","acknowledgement":"` + ack + `"` + extra + `}`
	}
	for name, change := range map[string]func(*http.Request) *http.Request{
		"idempotency key": func(r *http.Request) *http.Request { r.Header.Set("Idempotency-Key", "k"); return r },
		"header csrf":     func(r *http.Request) *http.Request { r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43)); return r },
		"foreign origin":  func(r *http.Request) *http.Request { r.Header.Set("Origin", "https://evil.example"); return r },
		"query": func(r *http.Request) *http.Request {
			r.URL.RawQuery = "channel=" + string(popupChannel)
			r.RequestURI = r.URL.RequestURI()
			return r
		},
		"get": func(r *http.Request) *http.Request { r.Method = http.MethodGet; return r },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, owner, r := popupCompleteFixture(t)
			w := servePopupComplete(t, c, change(r))
			if w.Code == http.StatusOK || owner.completes != 0 {
				t.Fatal("open popup-complete request reached the native owner", w.Code)
			}
		})
	}
	for name, payload := range map[string]string{
		"extra member":     body(string(popupChannel), "c2VhbGVk", popupSecret, `,"state":"x"`),
		"short channel":    body(string(popupChannel)[:42], "c2VhbGVk", popupSecret, ""),
		"padded result":    body(string(popupChannel), "c2VhbGVk=", popupSecret, ""),
		"short ack":        body(string(popupChannel), "c2VhbGVk", popupSecret[:42], ""),
		"zero ack":         body(string(popupChannel), "c2VhbGVk", base64.RawURLEncoding.EncodeToString(make([]byte, 32)), ""),
		"missing ack":      `{"channel":"` + string(popupChannel) + `","result":"c2VhbGVk","other":"x"}`,
		"numeric channel":  `{"channel":1,"result":"c2VhbGVk","acknowledgement":"` + popupSecret + `"}`,
		"oversized result": body(string(popupChannel), strings.Repeat("A", oauth.MaxEncryptedIdentityResultBytes+1), popupSecret, ""),
	} {
		t.Run(name, func(t *testing.T) {
			c, _, owner, _ := popupCompleteFixture(t)
			_, _, _, _, callback, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
			w := servePopupComplete(t, c, popupCompleteRequest(t, callback, payload))
			if w.Code == http.StatusOK || owner.completes != 0 {
				t.Fatal("malformed popup-complete body reached the native owner", w.Code)
			}
		})
	}
}

func TestPopupFeatureRequiresCompleteComposition(t *testing.T) {
	complete, callback, owner, _ := popupCompleteFixture(t)
	start, _, _, _, _ := signinStartFixture(t)
	start.Rate = complete.Rate
	start.PopupMode = true
	callback.Signin.Popup = owner
	if _, err := oauthhttp.NewFeature(oauthhttp.FeatureConfig{SigninStart: &start, Callback: &callback, PopupComplete: &complete}); err != nil {
		t.Fatal("complete popup composition refused", err)
	}
	for name, change := range map[string]func(*oauthhttp.SigninStartConfig, *oauthhttp.Config, *oauthhttp.PopupCompleteConfig) *oauthhttp.PopupCompleteConfig{
		"popup start without completion": func(_ *oauthhttp.SigninStartConfig, _ *oauthhttp.Config, _ *oauthhttp.PopupCompleteConfig) *oauthhttp.PopupCompleteConfig {
			return nil
		},
		"completion without popup start": func(s *oauthhttp.SigninStartConfig, _ *oauthhttp.Config, p *oauthhttp.PopupCompleteConfig) *oauthhttp.PopupCompleteConfig {
			s.PopupMode = false
			return p
		},
		"callback without popup owner": func(_ *oauthhttp.SigninStartConfig, c *oauthhttp.Config, p *oauthhttp.PopupCompleteConfig) *oauthhttp.PopupCompleteConfig {
			c.Signin.Popup = nil
			return p
		},
		"another origin": func(_ *oauthhttp.SigninStartConfig, _ *oauthhttp.Config, p *oauthhttp.PopupCompleteConfig) *oauthhttp.PopupCompleteConfig {
			p.Origin = "https://other.example"
			return p
		},
		"another audience": func(_ *oauthhttp.SigninStartConfig, _ *oauthhttp.Config, p *oauthhttp.PopupCompleteConfig) *oauthhttp.PopupCompleteConfig {
			p.Audience = "service-b"
			return p
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, c, p := start, callback, complete
			signin := *callback.Signin
			c.Signin = &signin
			selected := change(&s, &c, &p)
			if _, err := oauthhttp.NewFeature(oauthhttp.FeatureConfig{SigninStart: &s, Callback: &c, PopupComplete: selected}); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("incomplete popup composition accepted", err)
			}
		})
	}
}

// With MFA selected, an enrolled user's popup commit answers the OAuth MFA
// challenge like signin-token: 200 mfa_required naming the continuation, its
// one-time bearer only in X-MFA-Token, and no session or synchronizer.
func TestPopupCompleteDeliversTheMFAChallenge(t *testing.T) {
	c, _, owner, r := popupCompleteFixture(t)
	c.MFA = true
	challenge, wire := signinTokenMFAChallenge(t, c.Now(), c.CallbackAllowlist[0], true)
	owner.complete = oauth.SigninCallbackResult{MFA: &challenge}
	w := servePopupComplete(t, c, r)
	var body struct {
		Status             string
		ChallengeID        string
		ChallengeMethods   []string
		ChallengeExpiresAt string
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Status != "mfa_required" || body.ChallengeID != "AwMDAwMDAwMDAwMDAwMDAw" || len(body.ChallengeMethods) != 1 || body.ChallengeExpiresAt == "" {
		t.Fatal("the popup MFA challenge was not answered", w.Code, w.Body.String())
	}
	if w.Header().Get("X-MFA-Token") != wire || strings.Contains(w.Body.String(), wire) || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("the popup MFA bearer was not delivered once in its header alone")
	}
}

// Without MFA selected, a challenge result is refused and never delivered.
func TestPopupCompleteRefusesAnMFAChallengeItDidNotSelect(t *testing.T) {
	c, _, owner, r := popupCompleteFixture(t)
	challenge, wire := signinTokenMFAChallenge(t, c.Now(), c.CallbackAllowlist[0], true)
	owner.complete = oauth.SigninCallbackResult{MFA: &challenge}
	w := servePopupComplete(t, c, r)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("X-MFA-Token") != "" || strings.Contains(w.Body.String(), wire) || strings.Contains(w.Body.String(), "mfa_required") || len(w.Result().Cookies()) != 0 {
		t.Fatal("an unselected popup MFA challenge was delivered", w.Code, w.Body.String())
	}
}

// A replayed challenge is the closed one-use transaction: 409 replayed, never
// a second mfa_required or bearer.
func TestPopupCompleteAnswersAReplayedMFAChallengeAsReplayed(t *testing.T) {
	c, _, owner, r := popupCompleteFixture(t)
	c.MFA = true
	challenge, _ := signinTokenMFAChallenge(t, c.Now(), c.CallbackAllowlist[0], false)
	owner.complete = oauth.SigninCallbackResult{MFA: &challenge}
	w := servePopupComplete(t, c, r)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "replayed") || strings.Contains(w.Body.String(), "mfa_required") || w.Header().Get("X-MFA-Token") != "" || len(w.Result().Cookies()) != 0 {
		t.Fatal("a replayed popup MFA challenge was answered again", w.Code, w.Body.String())
	}
}

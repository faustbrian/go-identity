//go:build integration && browser

package reference_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	oauthproxy "github.com/faustbrian/go-identity/oauth/proxy"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// The existing fixture first signs up, verifies, password-authenticates and
// links the user through the genuine Reference graph. Only the upstream issuer
// is fake. Chromium, not Go or an injected script, executes the shipped relay.
func TestBrowserReferenceOAuthProxyPreviewSignin(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true,
		oauthProxyPreview: true, oauthProxyPreviewConsumer: proveBrowserReferenceOAuthProxyPreview,
	}, true)
}

func proveBrowserReferenceOAuthProxyPreview(t *testing.T, ctx context.Context, p *referenceOAuthProxyPreviewProof, c reference.StoreConfiguration, features reference.FeatureSet, preview *httptest.Server, origin string, user identity.UserID) {
	t.Helper()
	f := newLiveStoresProfile(t, ctx, true, true)
	productionConfig := p.production
	installOAuthProxyProductionFixture(t, ctx, f, productionConfig, true)
	runtimePool := newOAuthProxyProductionRuntimePool(t, ctx, f)
	productionConfig.HTTP = oauthProxyProductionHTTPConfiguration(t, runtimePool)
	production, err := reference.NewOAuthProxyProduction(runtimePool, productionConfig)
	if err != nil {
		t.Fatal("construct the unchanged production proxy owner", err)
	}
	productionServer := httptest.NewTLSServer(production.Handler())
	t.Cleanup(productionServer.Close)
	var previewDB, productionDB string
	if err := p.previewPool.Raw().QueryRow(ctx, `SELECT current_database()`).Scan(&previewDB); err != nil {
		t.Fatal("read the browser preview database identity", err)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT current_database()`).Scan(&productionDB); err != nil || previewDB == productionDB {
		t.Fatal("browser preview and production must own different databases", err)
	}
	sessionTable := pgx.Identifier{c.Session.Native.Execution.Repository.Schema, "sessions"}.Sanitize()
	countSessions := func() int64 {
		t.Helper()
		var count int64
		if err := p.previewPool.Raw().QueryRow(ctx, "SELECT count(*) FROM "+sessionTable+" WHERE tenant_id=$1 AND user_id=$2", string(otpTenant), string(user)).Scan(&count); err != nil {
			t.Fatal("read committed preview sessions", err)
		}
		return count
	}
	beforeSessions := countSessions()
	browser := startReferenceOAuthPreviewBrowser(t, ctx, origin, preview.Certificate())
	readSession := func(want bool) {
		t.Helper()
		got := browser.request(t, http.MethodGet, "/v1/session/get", nil, "", "")
		var state struct {
			Authenticated bool `json:"authenticated"`
			Principal     struct {
				UserID string `json:"userID"`
			} `json:"principal"`
		}
		if got.Status != http.StatusOK || got.Cache != "no-store" || json.Unmarshal(got.Body, &state) != nil || state.Authenticated != want || want && state.Principal.UserID != string(user) {
			t.Fatal("original browser session read disagrees with preview authority", got.Status)
		}
	}
	readSession(false)
	issued := browser.request(t, http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "oauth-proxy", "remember": false}, "", "")
	var flowResult struct {
		Issued bool   `json:"issued"`
		Flow   string `json:"flowID"`
	}
	if issued.Status != http.StatusOK || json.Unmarshal(issued.Body, &flowResult) != nil || !flowResult.Issued {
		t.Fatal("browser could not issue its original proxy flow", issued.Status)
	}
	flow, err := identity.ParsePreAuthTransactionID(flowResult.Flow)
	if err != nil {
		t.Fatal("invalid original browser flow")
	}
	var original []struct{ Name, Value string }
	if json.Unmarshal(browser.operation(t, map[string]any{"op": "cookies"}), &original) != nil {
		t.Fatal("read original browser custody privately")
	}
	flowPolicy, err := c.SocialOAuth.Signin.FlowCookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	devicePolicy, err := c.HTTPPreAuth.Device.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	deviceCodec, err := session.NewBrowserDeviceCodec(*c.HTTPPreAuth.Device)
	if err != nil {
		t.Fatal(err)
	}
	var flowCookie authentication.BearerCredential
	var deviceID string
	for _, cookie := range original {
		switch cookie.Name {
		case flowPolicy.Name:
			flowCookie = authentication.NewBearerCredential(cookie.Value)
		case devicePolicy.Name:
			device, resolveErr := deviceCodec.Resolve(ctx, time.Now(), otpTenant, origin, cookie.Value)
			if resolveErr != nil {
				t.Fatal("resolve the browser-issued device")
			}
			deviceID = device.DeviceID()
		default:
			t.Fatal("preauth browser acquired unexpected session authority")
		}
	}
	if len(original) != 2 || flowCookie.Token() == "" || deviceID == "" {
		t.Fatal("browser lost original flow or device custody")
	}
	remember, err := session.ResolveRememberPolicy(session.RememberDefault, c.HTTPPreAuth.Lifetime)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	beforeExchanges, beforeRevocations := p.provider.exchanges.Load(), p.provider.proxyRevocations.Load()
	authorization, err := features.StartOAuthProxyPreview(ctx, production, reference.OAuthProxyPreviewStartRequest{
		Initiation: oauthproxy.InitiationRequest{
			Credential: authentication.NewBearerCredential("synthetic-production-preview-invocation"),
			CommandID:  command, TransactionID: flow, RequestFingerprint: sha256.Sum256([]byte("reference-browser-preview-original")), Remember: remember,
		}, FlowCookie: flowCookie, Network: "127.0.0.1", Device: deviceID,
	})
	if err != nil {
		t.Fatal("start the original browser flow through both Reference owners", err)
	}
	// This is the incumbent controlled-provider TLS exchange. The actual relay
	// below is deliberately not reconstructed as a Go POST or browser fetch.
	providerClient := *p.provider.server.Client()
	providerClient.Timeout = 5 * time.Second
	providerClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, authorization.URL(), nil)
	if err != nil {
		t.Fatal("build controlled provider request")
	}
	authorized, err := providerClient.Do(request)
	if err != nil {
		t.Fatal("controlled provider authorization failed")
	}
	authorized.Body.Close()
	callback, err := url.Parse(authorized.Header.Get("Location"))
	if err != nil || authorized.StatusCode != http.StatusSeeOther || callback.Scheme+"://"+callback.Host+callback.Path != p.provider.proxyRedirect {
		t.Fatal("controlled issuer changed the registered production callback")
	}
	productionClient := productionServer.Client()
	productionClient.Timeout = 5 * time.Second
	productionClient.CheckRedirect = providerClient.CheckRedirect
	request, err = http.NewRequestWithContext(ctx, http.MethodGet, productionServer.URL+callback.RequestURI(), nil)
	if err != nil {
		t.Fatal("build original production callback")
	}
	request.Host = "production.example"
	forwarded, err := productionClient.Do(request)
	if err != nil {
		t.Fatal("original production callback failed")
	}
	body, readErr := io.ReadAll(io.LimitReader(forwarded.Body, 1025))
	closeErr := forwarded.Body.Close()
	handoff, err := url.Parse(forwarded.Header.Get("Location"))
	if err != nil || readErr != nil || closeErr != nil || len(body) != 0 || forwarded.StatusCode != http.StatusSeeOther || len(forwarded.Cookies()) != 0 || handoff.Scheme+"://"+handoff.Host+handoff.Path != origin+reference.OAuthProxyPreviewPath || handoff.RawQuery != "" || forwarded.Header.Get("Cache-Control") != "no-store" || forwarded.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("production did not return the exact private fragment handoff")
	}
	parts := strings.Split(handoff.Fragment, ".")
	if len(parts) != 3 || parts[0] != "identity-proxy-v1" || parts[1] != string(flow) {
		t.Fatal("production changed the browser flow")
	}
	envelope, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(envelope) == 0 || len(envelope) > 8192 {
		t.Fatal("invalid browser handoff envelope")
	}
	defer clear(envelope)
	if countSessions() != beforeSessions {
		t.Fatal("proxy preparation created a preview session")
	}
	var arrived bool
	if json.Unmarshal(browser.operation(t, map[string]any{"op": "handoff", "url": handoff.String()}), &arrived) != nil || !arrived {
		t.Fatal("shipped browser relay did not reach its configured success path")
	}
	readSession(true)
	if countSessions() != beforeSessions+1 || p.provider.exchanges.Load() != beforeExchanges+1 || p.provider.proxyRevocations.Load() != beforeRevocations+1 {
		t.Fatal("browser completion did not commit exactly one session and one disposed exchange")
	}
	var cookies []struct {
		Name, SameSite, Domain, Path string
		Secure, HTTPOnly, Session    bool
	}
	if json.Unmarshal(browser.operation(t, map[string]any{"op": "cookie-metadata"}), &cookies) != nil {
		t.Fatal("read browser cookie metadata")
	}
	var sessionCookies int
	for _, cookie := range cookies {
		if cookie.Name == flowPolicy.Name {
			t.Fatal("successful relay retained original flow cookie")
		}
		if cookie.Name == devicePolicy.Name {
			continue
		}
		if !cookie.Secure || !cookie.Session || cookie.SameSite != "Lax" || cookie.Domain != "identity.example" || cookie.Path != "/" {
			t.Fatal("relay changed default browser-session cookie policy")
		}
		if cookie.Name == "__Host-identity_csrf" && cookie.HTTPOnly || cookie.Name != "__Host-identity_csrf" && !cookie.HTTPOnly {
			t.Fatal("relay changed browser cookie visibility")
		}
		sessionCookies++
	}
	if sessionCookies != 2 {
		t.Fatal("relay omitted native session or CSRF cookie")
	}
	var logout referenceBrowserHTTP
	if json.Unmarshal(browser.operation(t, map[string]any{"op": "logout"}), &logout) != nil || logout.Status != http.StatusOK {
		t.Fatal("original browser strict logout failed")
	}
	readSession(false)
	var noProductionIdentity bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*)=0 FROM identity.users) AND to_regclass('identity.accounts') IS NULL AND to_regclass($2) IS NULL AND
 (SELECT count(*)=1 AND bool_and(outcome=1 AND handoff_ciphertext=$1 AND state_proof_ciphertext IS NULL AND pkce_ciphertext IS NULL) FROM synthetic_oauth.proxy_transactions)`, envelope, sessionTable).Scan(&noProductionIdentity); err != nil || !noProductionIdentity {
		t.Fatal("browser journey wrote production identity or session state", err)
	}
}

// Reuses the incumbent Node/WebSocket CDP runtime and private pipe protocol,
// without enabling WebAuthn or changing the existing browser helper.
func startReferenceOAuthPreviewBrowser(t *testing.T, ctx context.Context, origin string, certificate *x509.Certificate) *referencePasskeyBrowser {
	t.Helper()
	binary := os.Getenv("WEBAUTHN_BROWSER_BINARY")
	if binary == "" {
		t.Fatal("WEBAUTHN_BROWSER_BINARY required for selected browser interoperability")
	}
	profile := t.TempDir()
	pin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	bounded, cancel := context.WithTimeout(ctx, 40*time.Second)
	t.Cleanup(cancel)
	chrome := exec.CommandContext(bounded, binary, "--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update", "--disable-default-apps", "--password-store=basic", "--use-mock-keychain", "--no-proxy-server", "--host-resolver-rules=MAP identity.example 127.0.0.1", "--ignore-certificate-errors-spki-list="+base64.StdEncoding.EncodeToString(pin[:]), "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "--user-data-dir="+profile, "about:blank")
	chrome.Stdout, chrome.Stderr = io.Discard, io.Discard
	chrome.WaitDelay = time.Second
	if chrome.Start() != nil {
		t.Fatal("isolated preview browser startup")
	}
	t.Cleanup(func() { cancel(); _ = chrome.Wait() })
	var endpoint string
	for range 400 {
		wire, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if err == nil {
			parts := strings.Split(strings.TrimSpace(string(wire)), "\n")
			if len(parts) == 2 {
				endpoint = "ws://127.0.0.1:" + parts[0] + parts[1]
				break
			}
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-bounded.Done():
			timer.Stop()
			t.Fatal("preview browser startup deadline")
		case <-timer.C:
		}
	}
	if endpoint == "" {
		t.Fatal("preview browser loopback endpoint unavailable")
	}
	node := exec.CommandContext(bounded, "node", "--input-type=module", "-e", referenceOAuthPreviewBrowserDriver, endpoint, origin, reference.OAuthProxyPreviewPath)
	node.Stderr = io.Discard
	node.WaitDelay = time.Second
	input, err := node.StdinPipe()
	if err != nil {
		t.Fatal("preview browser driver input")
	}
	output, err := node.StdoutPipe()
	if err != nil {
		input.Close()
		t.Fatal("preview browser driver output")
	}
	if node.Start() != nil {
		input.Close()
		output.Close()
		t.Fatal("preview browser driver startup")
	}
	t.Cleanup(func() { input.Close(); cancel(); _ = node.Wait(); output.Close() })
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	if !scanner.Scan() {
		t.Fatal("preview browser driver initialization")
	}
	var ready struct{ Ready, Secure bool }
	if json.Unmarshal(scanner.Bytes(), &ready) != nil || !ready.Ready || !ready.Secure {
		t.Fatal("secure original preview browser unavailable")
	}
	return &referencePasskeyBrowser{input: input, output: scanner}
}

const referenceOAuthPreviewBrowserDriver = `
import readline from 'node:readline';
async function main() {
 const [endpoint, origin, relayPath] = process.argv.slice(1);
 const socket = new WebSocket(endpoint);
 await new Promise((resolve,reject) => { socket.addEventListener('open',resolve,{once:true}); socket.addEventListener('error',reject,{once:true}); });
 let next=0; const pending=new Map(); let onNavigation;
 socket.addEventListener('message', event => {
  const m=JSON.parse(event.data);
  if(m.method==='Page.frameNavigated' && !m.params.frame.parentId) onNavigation?.(m.params.frame.url);
  if(m.id) { const p=pending.get(m.id); if(p) { pending.delete(m.id); clearTimeout(p.timer); m.error?p.reject(new Error('cdp-error')):p.resolve(m.result); } }
 });
 function send(method,params={},sessionId) { const id=++next; return new Promise((resolve,reject) => { const timer=setTimeout(()=>{pending.delete(id);reject(new Error('cdp-timeout'));},20000); pending.set(id,{resolve,reject,timer}); socket.send(JSON.stringify({id,method,params,...(sessionId?{sessionId}:{})})); }); }
 const {targetId}=await send('Target.createTarget',{url:'about:blank'});
 const {sessionId}=await send('Target.attachToTarget',{targetId,flatten:true});
 await send('Page.enable',{},sessionId);
 async function evaluate(expression) { const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true},sessionId); if(r.exceptionDetails||r.result.value===undefined) throw new Error('evaluation-failed'); return r.result.value; }
 async function navigate(url,expected) {
  let timer;
  const arrival=new Promise((resolve,reject)=>{timer=setTimeout(()=>reject(new Error('navigation-timeout')),18000);onNavigation=u=>{if(u===expected)resolve();};});
  try { const r=await send('Page.navigate',{url},sessionId); if(r.errorText)throw new Error('navigation-failed'); await arrival;
   // The committed document, not the previous document's runtime, owns reads.
   for(let i=0;i<100;i++){try{if(await evaluate('location.href === '+JSON.stringify(expected)+' && document.readyState !== "loading"'))return;}catch{} await new Promise(r=>setTimeout(r,20));}
   throw new Error('document-timeout');
  } finally {clearTimeout(timer);onNavigation=undefined;}
 }
 await navigate(origin+'/v1/session/get',origin+'/v1/session/get');
 const secure=await evaluate('isSecureContext && location.origin === '+JSON.stringify(origin));
 process.stdout.write(JSON.stringify({ready:true,secure})+'\n');
 const lines=readline.createInterface({input:process.stdin,crlfDelay:Infinity});
 for await(const line of lines) { try {
  const r=JSON.parse(line); let result;
  if(r.op==='cookies'||r.op==='cookie-metadata') {
   const {cookies}=await send('Network.getCookies',{urls:[origin]},sessionId);
   result=cookies.map(c=>r.op==='cookies'?{Name:c.name,Value:c.value}:{Name:c.name,SameSite:c.sameSite||'',Domain:c.domain,Path:c.path,Secure:c.secure,HTTPOnly:c.httpOnly,Session:c.session});
  } else if(r.op==='handoff') {
   const u=new URL(r.url); if(u.origin!==origin||u.pathname!==relayPath||u.search)throw new Error('invalid-handoff');
   await navigate(r.url,origin+'/social/complete'); result=true;
  } else if(r.op==='fetch'||r.op==='logout') {
   if(r.op==='logout'){r.method='POST';r.path='/v1/session/signout';r.body={};}
   if(!['GET','POST'].includes(r.method)||!/^\/v1\/[a-z0-9\/-]+$/.test(r.path))throw new Error('invalid-request');
   result=await evaluate('(async()=>{const r='+JSON.stringify(r)+';const headers={};if(r.method==="POST")headers["Content-Type"]="application/json";if(r.op==="logout"){const cookie=document.cookie.split("; ").find(c=>c.startsWith("__Host-identity_csrf="));if(!cookie)throw new Error("csrf-unavailable");headers["X-CSRF-Token"]=cookie.slice(cookie.indexOf("=")+1);}const response=await fetch(r.path,{method:r.method,headers,credentials:"same-origin",redirect:"error",signal:AbortSignal.timeout(5000),...(r.method==="POST"?{body:JSON.stringify(r.body)}:{})});const wire=await response.text();if(wire.length>16384)throw new Error("response-bound");return {status:response.status,body:JSON.parse(wire),cache:response.headers.get("Cache-Control")||""};})()');
  } else throw new Error('unsupported-operation');
  process.stdout.write(JSON.stringify({result})+'\n');
 } catch { process.stdout.write(JSON.stringify({error:'browser-operation-failed'})+'\n'); } }
 await send('Browser.close'); socket.close();
}
main().catch(()=>process.stdout.write(JSON.stringify({ready:false})+'\n',()=>process.exit(1)));
`

//go:build integration && browser

package reference_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
)

func TestBrowserReferenceEnterpriseSAMLIDPConfirmation(t *testing.T) {
	var document atomic.Value
	idpWeb := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, ready := document.Load().(string)
		if !ready || r.Method != http.MethodGet || r.URL.Path != "/saml-browser-fixture" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, page)
	}))
	t.Cleanup(idpWeb.Close)
	idpOrigin := strings.Replace(idpWeb.URL, "127.0.0.1", "idp.example", 1)
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseSAML: true, enterpriseSAMLIDP: true,
		enterpriseSAMLIDPOrigin: idpOrigin,
		enterpriseSAMLIDPConsumer: func(t *testing.T, ctx context.Context, _ *http.Client, origin string, spWeb *httptest.Server,
			selection *reference.HTTPEnterpriseSAMLConfiguration, selected enterpriseProvisioned, idp referenceSAMLIdPFixture) {
			path := "/saml2/" + string(selected.provider) + "/idp-init"
			assertion := idp.signedUnsolicitedPOSTResponse(t, referenceSAMLResponseInput{
				Issuer: referenceSAMLIdPEntity, Audience: origin + "/saml2/" + string(selected.provider) + "/metadata", ACS: origin + path,
				NameID: enterpriseProviderSubject, ResponseID: "_reference_real_browser_idp_response", AssertionID: "_reference_real_browser_idp_assertion", Now: time.Now().UTC(),
			})
			document.Store(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Test identity provider</title></head><body>` +
				`<form method="post" action="` + html.EscapeString(origin+path) + `"><input type="hidden" name="SAMLResponse" value="` +
				html.EscapeString(assertion) + `"><button type="submit">Sign in</button></form></body></html>`)
			browser := startReferenceSAMLIDPBrowser(t, ctx, origin, idpOrigin, path, spWeb.Certificate(), idpWeb.Certificate())
			proveReferenceSAMLIDPBrowserConfirmation(t, browser, origin, idpOrigin, path, selection.SuccessCallback, selected)
		},
	})
}

func proveReferenceSAMLIDPBrowserConfirmation(t *testing.T, browser *referencePasskeyBrowser, origin, idpOrigin, path, success string, selected enterpriseProvisioned) {
	t.Helper()
	var arrival struct {
		Secure, ConfirmationDocument, OriginalCustody, NoSession bool
		Origin, FetchSite                                        string
	}
	if json.Unmarshal(browser.operation(t, map[string]any{"op": "arrive"}), &arrival) != nil ||
		!arrival.Secure || !arrival.ConfirmationDocument || !arrival.OriginalCustody || !arrival.NoSession ||
		arrival.Origin != idpOrigin || arrival.FetchSite != "cross-site" {
		t.Fatal("external IdP document POST did not stop at secure, unauthenticated browser confirmation")
	}
	var confirmed struct {
		Arrived, OriginalCustody bool
		Origin, FetchSite        string
	}
	if json.Unmarshal(browser.operation(t, map[string]any{"op": "confirm", "success": success}), &confirmed) != nil ||
		!confirmed.Arrived || !confirmed.OriginalCustody || confirmed.Origin != origin || confirmed.FetchSite != "same-origin" {
		t.Fatal("shipped confirmation document did not submit same-origin with its original exact-path custody")
	}
	read := func(want bool) {
		t.Helper()
		got := browser.request(t, http.MethodGet, "/v1/session/get", nil, "", "")
		var result sessionhttp.GetResponse
		if got.Status != http.StatusOK || got.Cache != "no-store" || json.Unmarshal(got.Body, &result) != nil || result.Authenticated != want {
			t.Fatal("real browser session read disagrees with IdP confirmation authority", got.Status)
		}
		if want && (result.Session == nil || result.Principal == nil || result.Principal.UserID != selected.user || result.Principal.TenantID != otpTenant) {
			t.Fatal("real browser IdP session selected another tenant or linked user")
		}
	}
	read(true)
	var cookies []struct {
		Name, SameSite, Path, Domain string
		Secure, HTTPOnly, Session    bool
	}
	if json.Unmarshal(browser.operation(t, map[string]any{"op": "cookie-metadata"}), &cookies) != nil || len(cookies) != 2 {
		t.Fatal("real browser did not clear pending custody and retain exactly the two normal cookies")
	}
	for _, cookie := range cookies {
		if cookie.Name == "__Secure-identity_frontchannel" || cookie.SameSite != "Lax" || !cookie.Secure || !cookie.Session || cookie.Path != "/" || cookie.Domain != strings.Split(strings.TrimPrefix(origin, "https://"), ":")[0] {
			t.Fatal("real browser confirmation changed the normal Lax/browser-session cookie boundary")
		}
		if cookie.Name == "__Host-identity_csrf" && cookie.HTTPOnly || cookie.Name != "__Host-identity_csrf" && !cookie.HTTPOnly {
			t.Fatal("real browser confirmation changed session/CSRF visibility")
		}
	}
	var logout referenceBrowserHTTP
	if json.Unmarshal(browser.operation(t, map[string]any{"op": "logout"}), &logout) != nil || logout.Status != http.StatusOK {
		t.Fatal("real browser IdP session normal logout failed")
	}
	read(false)
	if json.Unmarshal(browser.operation(t, map[string]any{"op": "cookie-metadata"}), &cookies) != nil || len(cookies) != 0 {
		t.Fatal("real browser normal logout retained session or confirmation cookies")
	}
}

// Reuses the incumbent private Node/WebSocket CDP pipe, with no request
// interception or Cookie/Origin injection. Only the two owned TLS keys are
// trusted and only idp.example is mapped to the fixture's loopback listener.
func startReferenceSAMLIDPBrowser(t *testing.T, ctx context.Context, origin, idpOrigin, path string, certificates ...*x509.Certificate) *referencePasskeyBrowser {
	t.Helper()
	binary := os.Getenv("WEBAUTHN_BROWSER_BINARY")
	if binary == "" {
		t.Fatal("WEBAUTHN_BROWSER_BINARY required for selected SAML browser interoperability")
	}
	pins := make([]string, 0, len(certificates))
	for _, certificate := range certificates {
		pin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
		pins = append(pins, base64.StdEncoding.EncodeToString(pin[:]))
	}
	profile := t.TempDir()
	bounded, cancel := context.WithTimeout(ctx, 40*time.Second)
	t.Cleanup(cancel)
	chrome := exec.CommandContext(bounded, binary, "--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update", "--disable-default-apps", "--password-store=basic", "--use-mock-keychain", "--no-proxy-server", "--host-resolver-rules=MAP idp.example 127.0.0.1", "--ignore-certificate-errors-spki-list="+strings.Join(pins, ","), "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "--user-data-dir="+profile, "about:blank")
	chrome.Stdout, chrome.Stderr = io.Discard, io.Discard
	chrome.WaitDelay = time.Second
	start := func(command *exec.Cmd, label string) {
		t.Helper()
		if command.Start() != nil {
			t.Fatal(label + " startup failed")
		}
		if _, err := exec.Command("ps", "-p", strconv.Itoa(command.Process.Pid), "-o", "command=").Output(); err != nil {
			t.Fatal(label + " process confirmation failed")
		}
		t.Logf("%s_pid=%d", label, command.Process.Pid)
	}
	start(chrome, "saml_browser")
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
			t.Fatal("SAML browser startup deadline")
		case <-timer.C:
		}
	}
	if endpoint == "" {
		t.Fatal("SAML browser loopback endpoint unavailable")
	}
	node := exec.CommandContext(bounded, "node", "--input-type=module", "-e", referenceSAMLIDPBrowserDriver, endpoint, origin, idpOrigin, path)
	node.Stderr = io.Discard
	node.WaitDelay = time.Second
	input, err := node.StdinPipe()
	if err != nil {
		t.Fatal("SAML browser driver input")
	}
	output, err := node.StdoutPipe()
	if err != nil {
		_ = input.Close()
		t.Fatal("SAML browser driver output")
	}
	start(node, "saml_browser_driver")
	t.Cleanup(func() { _ = input.Close(); _ = node.Wait(); _ = output.Close() })
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	if !scanner.Scan() {
		t.Fatal("SAML browser driver initialization")
	}
	var ready struct{ Ready, Secure bool }
	if json.Unmarshal(scanner.Bytes(), &ready) != nil || !ready.Ready || !ready.Secure {
		t.Fatal("secure real SAML browser origin unavailable")
	}
	return &referencePasskeyBrowser{input: input, output: scanner}
}

const referenceSAMLIDPBrowserDriver = `
import readline from 'node:readline';
async function main() {
 const [endpoint, origin, idpOrigin, path] = process.argv.slice(1);
 const socket = new WebSocket(endpoint);
 await new Promise((resolve,reject) => { socket.addEventListener('open',resolve,{once:true}); socket.addEventListener('error',reject,{once:true}); });
 let next=0; const pending=new Map(); let onNavigation;
 const posts=new Set(), extras=[];
 socket.addEventListener('message', event => {
  const m=JSON.parse(event.data);
  if(m.method==='Page.frameNavigated' && !m.params.frame.parentId) onNavigation?.(m.params.frame.url);
  if(m.method==='Network.requestWillBeSent' && m.params.request.url===origin+path && m.params.request.method==='POST') posts.add(m.params.requestId);
  if(m.method==='Network.requestWillBeSentExtraInfo') extras.push(m.params);
  if(m.id) { const p=pending.get(m.id); if(p) { pending.delete(m.id); clearTimeout(p.timer); m.error?p.reject(new Error('cdp-error')):p.resolve(m.result); } }
 });
 function send(method,params={},sessionId) { const id=++next; return new Promise((resolve,reject) => { const timer=setTimeout(()=>{pending.delete(id);reject(new Error('cdp-timeout'));},12000); pending.set(id,{resolve,reject,timer}); socket.send(JSON.stringify({id,method,params,...(sessionId?{sessionId}:{})})); }); }
 const {targetId}=await send('Target.createTarget',{url:'about:blank'});
 const {sessionId}=await send('Target.attachToTarget',{targetId,flatten:true});
 await send('Page.enable',{},sessionId);
 await send('Network.enable',{},sessionId);
 async function evaluate(expression) { const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true},sessionId); if(r.exceptionDetails||r.result.value===undefined) throw new Error('evaluation-failed'); return r.result.value; }
 async function navigation(expected,action) {
  let timer;
  const arrival=new Promise((resolve,reject)=>{timer=setTimeout(()=>reject(new Error('navigation-timeout')),12000);onNavigation=u=>{if(u===expected)resolve();};});
  try { await action(); await arrival;
   for(let i=0;i<100;i++){try{if(await evaluate('location.href === '+JSON.stringify(expected)+' && document.readyState !== "loading"'))return;}catch{} await new Promise(r=>setTimeout(r,20));}
   throw new Error('document-timeout');
  } finally {clearTimeout(timer);onNavigation=undefined;}
 }
 async function navigate(url) { await navigation(url,async()=>{const r=await send('Page.navigate',{url},sessionId);if(r.errorText)throw new Error('navigation-failed');}); }
 async function cookies() { return (await send('Network.getCookies',{urls:[origin+'/',origin+path]},sessionId)).cookies; }
 function header(headers,name) { return Object.entries(headers).find(([key])=>key.toLowerCase()===name.toLowerCase())?.[1]||''; }
 let originalCustody='';
 function observedPost(from) {
  const e=extras.find(e=>posts.has(e.requestId)&&header(e.headers,'origin')===from);
  if(!e)throw new Error('missing-browser-request');
  const sent=header(e.headers,'cookie').split(';').map(c=>c.trim()).filter(c=>c.startsWith('__Secure-identity_frontchannel='));
  return {Origin:header(e.headers,'origin'),FetchSite:header(e.headers,'sec-fetch-site'),OriginalCustody:sent.length===1&&sent[0].slice(sent[0].indexOf('=')+1)===originalCustody};
 }
 await navigate(idpOrigin+'/saml-browser-fixture');
 const secure=await evaluate('isSecureContext && location.origin === '+JSON.stringify(idpOrigin));
 process.stdout.write(JSON.stringify({ready:true,secure})+'\n');
 const lines=readline.createInterface({input:process.stdin,crlfDelay:Infinity});
 for await(const line of lines) { let stage='request'; try {
  const r=JSON.parse(line); let result;
  if(r.op==='arrive') {
   stage='idp-form-navigation';
   await navigation(origin+path,()=>evaluate('document.querySelector("form button[type=submit]").click();true'));
   stage='confirmation-document';
   const page=await evaluate('({secure:isSecureContext,origin:location.origin,referrer:document.referrer,method:document.querySelector("form")?.method,action:document.querySelector("form")?.getAttribute("action"),names:Array.from(document.querySelectorAll("form input")).map(i=>i.name),button:document.querySelector("form button")?.textContent})');
   stage='pending-cookie-metadata';
   const stored=await cookies(); const front=stored.find(c=>c.name==='__Secure-identity_frontchannel');
   const metadata=front&&front.secure&&front.httpOnly&&front.sameSite==='None'&&front.path===path&&!front.session&&front.expires*1000>Date.now()&&front.expires*1000<=Date.now()+300000;
   originalCustody=front?.value||'';
   stage='idp-form-request-headers';
   // The shipped confirmation document deliberately denies fetch through its
   // CSP. Inspect actual browser cookie custody without relaxing that policy.
   result={...observedPost(idpOrigin),Secure:page.secure,ConfirmationDocument:page.origin===origin&&page.referrer.startsWith(idpOrigin+'/')&&page.method==='post'&&page.action===path&&page.names.length===2&&page.names.includes('pending')&&page.names.includes('confirmation')&&page.button==='Continue signing in',OriginalCustody:!!metadata,NoSession:stored.length===1&&!!front};
  } else if(r.op==='confirm') {
   if(new URL(r.success).origin!==origin)throw new Error('invalid-success');
   stage='confirmation-navigation';
   await navigation(r.success,()=>evaluate('document.querySelector("form button[type=submit]").click();true'));
   stage='confirmation-request-headers';
   result={...observedPost(origin),Arrived:true};
  } else if(r.op==='cookie-metadata') {
   result=(await cookies()).map(c=>({Name:c.name,SameSite:c.sameSite||'',Domain:c.domain,Path:c.path,Secure:c.secure,HTTPOnly:c.httpOnly,Session:c.session}));
  } else if(r.op==='fetch'||r.op==='logout') {
   stage=r.op==='logout'?'session-logout':'session-read';
   if(r.op==='logout'){r.method='POST';r.path='/v1/session/signout';r.body={};}
   if(!['GET','POST'].includes(r.method)||!/^\/v1\/[a-z0-9\/-]+$/.test(r.path))throw new Error('invalid-request');
   result=await evaluate('(async()=>{const r='+JSON.stringify(r)+';const headers={};if(r.method==="POST")headers["Content-Type"]="application/json";if(r.op==="logout"){const cookie=document.cookie.split("; ").find(c=>c.startsWith("__Host-identity_csrf="));if(!cookie)throw new Error("csrf-unavailable");headers["X-CSRF-Token"]=cookie.slice(cookie.indexOf("=")+1);}const response=await fetch(r.path,{method:r.method,headers,credentials:"same-origin",redirect:"error",signal:AbortSignal.timeout(5000),...(r.method==="POST"?{body:JSON.stringify(r.body)}:{})});const wire=await response.text();if(wire.length>16384)throw new Error("response-bound");return {status:response.status,body:JSON.parse(wire),cache:response.headers.get("Cache-Control")||""};})()');
  } else throw new Error('unsupported-operation');
  process.stdout.write(JSON.stringify({result})+'\n');
 } catch(e) {
   const safe=['cdp-error','cdp-timeout','evaluation-failed','navigation-timeout','document-timeout','navigation-failed','missing-browser-request'];
   process.stdout.write(JSON.stringify({error:stage+':'+(safe.includes(e.message)?e.message:'browser-operation-failed')})+'\n');
 } }
 try { await send('Browser.close'); } finally { socket.close(); }
}
main().catch(()=>process.stdout.write(JSON.stringify({ready:false})+'\n',()=>process.exit(1)));
`

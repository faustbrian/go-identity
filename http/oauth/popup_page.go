package oauthhttp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

// popupPageScript is the only script a popup page runs. It reads the inert
// JSON result and posts it to the opener at exactly the configured origin,
// never "*". Only when there is no opener, because a provider's
// Cross-Origin-Opener-Policy severed it, or postMessage threw, does it
// announce the result on a BroadcastChannel named after the channel instead.
// BroadcastChannel reaches only contexts of the page's own origin, so that
// fallback serves same-origin deployments only. It then closes the popup.
//
// Openers must accept the message only when event.origin is exactly the
// identity origin and event.source is the popup they opened, and must check
// the channel against the one signin-start returned.
const popupPageScript = `(()=>{const e=document.getElementById("identity-popup-result");const m=JSON.parse(e.textContent);const t=m.targetOrigin;const p={type:"identity.oauth.popup-result",channel:m.channel};if(m.error){p.error=m.error}else{p.result=m.result}let s=false;try{if(window.opener&&window.opener!==window){window.opener.postMessage(p,t);s=true}}catch(_){}if(!s){try{const b=new BroadcastChannel("identity.oauth.popup."+m.channel);b.postMessage(p);b.close()}catch(_){}}window.close()})();`

// popupPageCSP admits only the hashed static script: no inline data runs, no
// network fetch, form, base or framing is allowed.
var popupPageCSP = func() string {
	sum := sha256.Sum256([]byte(popupPageScript))
	return "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}()

// popupPageLimit bounds the rendered page.
const popupPageLimit = 16 << 10

// renderPopupPage writes the bounded popup result page. The page carries the
// channel and either the sealed result or the closed "denied" code, never a
// provider error text, token, session or identity. json.Marshal escapes <, >
// and &, so the data cannot leave its inert script element.
func renderPopupPage(w http.ResponseWriter, out oauth.PopupCallbackResult) error {
	if !out.Channel.Valid() || out.TargetOrigin == "" || out.Denied == (out.Result != "") || out.Result != "" && !out.Result.Valid() {
		return identityhttp.ErrUnavailable
	}
	data := struct {
		Channel      oauth.PopupChannel            `json:"channel"`
		Result       oauth.EncryptedIdentityResult `json:"result,omitempty"`
		Error        string                        `json:"error,omitempty"`
		TargetOrigin string                        `json:"targetOrigin"`
	}{Channel: out.Channel, Result: out.Result, TargetOrigin: out.TargetOrigin}
	if out.Denied {
		data.Error = "denied"
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return identityhttp.ErrUnavailable
	}
	page := make([]byte, 0, len(encoded)+len(popupPageScript)+256)
	page = append(page, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Signing in</title></head><body><script type="application/json" id="identity-popup-result">`...)
	page = append(page, encoded...)
	page = append(page, `</script><script>`...)
	page = append(page, popupPageScript...)
	page = append(page, `</script></body></html>`...)
	if len(page) > popupPageLimit {
		return identityhttp.ErrUnavailable
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", popupPageCSP)
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(page)
	return nil
}

package oauthhttp

import (
	"encoding/json"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

func wireOperation(c Config, callback bool) *identityhttp.WireOperation {
	text := func(min, max int) map[string]any {
		return map[string]any{"type": "string", "minLength": min, "maxLength": max}
	}
	parameter := func(name, location string, required bool, schema any) any {
		return map[string]any{"name": name, "in": location, "required": required, "schema": schema}
	}
	failed := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"enum": []string{"invalid_request", "denied", "conflict", "rate_limited", "unavailable"}}}}
	response := func(schema any) any {
		return map[string]any{"description": "No-store result without credential or provider diagnostics.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{}
	for _, code := range []string{"400", "403", "409", "429", "503"} {
		responses[code] = response(failed)
	}
	action := "identity.account.link-start"
	schemeName := "SocialLinkStartBrowser"
	if callback {
		schemeName = "SocialLinkCallbackBrowser"
	}
	definition := map[string]any{"operationId": action, "security": []any{map[string]any{schemeName: []string{}}}, "responses": responses}
	var signinSchemes []identityhttp.WireComponent
	if callback {
		action = "identity.oauth.callback"
		definition["operationId"] = action
		definition["description"] = "Selected query/S256 OIDC explicit-self linking callback. Exactly one code or provider error, immutable issuer and original state/browser are required. No actor, tenant, provider endpoint, idempotency header or fresh session lookup may replace native state authority. Native state is reserved before PKCE release/exchange; unknown outcomes never retry the code. Linking never issues a session."
		state := text(43, 43)
		state["writeOnly"] = true
		code := text(1, c.Provider.MaxCodeBytes)
		code["writeOnly"] = true
		parameters := []any{parameter("state", "query", true, state)}
		if c.OAuth2 == nil {
			parameters = append(parameters, parameter("iss", "query", true, map[string]any{"const": c.Provider.Issuer}))
		}
		definition["parameters"] = append(parameters, parameter("code", "query", false, code), parameter("error", "query", false, text(1, 256)), parameter("error_description", "query", false, text(0, 1024)), parameter("error_uri", "query", false, text(1, 2048)))
		responses["303"] = map[string]any{"description": "Committed linking redirects to the original allowlisted success callback; terminal provider refusal redirects to the original allowlisted error callback without an identity. No session cookie is issued.", "headers": map[string]any{"Location": map[string]any{"required": true, "schema": text(1, 2048)}}}
		if c.Signin != nil {
			responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Known provider/IP or original-transaction denial: bounded ceiling seconds, not permission to re-exchange a code.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
			definition["description"] = "Selected query/S256 OIDC callback. Native keyed original state selects explicit-self linking or existing-account signin, never ambient cookies or a request mode. Issuer and original browser/device must match. Shared provider/IP admission precedes native attribution and transaction admission. No fresh session lookup, implicit signup or enrolled-MFA fallback. Only a new exact signin commit delivers its HttpOnly session cookie and separate browser-readable synchronizer cookie; replay and provider denial emit neither. All redirects retain the original allowlisted same-origin callback."
			security := []any{}
			if !missing(c.Callback) {
				security = append(security, map[string]any{schemeName: []string{}})
			}
			security = append(security, map[string]any{"SocialSigninCallbackFlow": []string{}, "SocialSigninCallbackDevice": []string{}})
			definition["security"] = security
			for _, selected := range []struct{ component, name, description string }{
				{"SocialSigninCallbackFlow", "__Host-identity_flow", "Exact original native preauth possession, not an active session."},
				{"SocialSigninCallbackDevice", "__Host-identity_device", "Original signed browser correlation; not authentication or MFA authority."},
			} {
				encoded, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": selected.name, "description": selected.description})
				signinSchemes = append(signinSchemes, identityhttp.WireComponent{Name: selected.component, Definition: encoded})
			}
			redirectDescription, cookieDescription := "Original allowlisted redirect. Linking, denial and historical replay deliver no new credentials. Fresh signin alone emits separate secure host-only session and readable CSRF cookies with original Remember semantics.", "Two separate fields only for new exact committed signin: HttpOnly session and browser-readable synchronizer token. Both Secure, host-only, Path=/, explicit SameSite and original expiry; never combine fields or expose tokens in URLs."
			if c.Signin.MFAHandoff {
				redirectDescription += callbackMFAHandoffWire
				cookieDescription += callbackMFAHandoffCookieWire
			}
			responses["303"] = map[string]any{"description": redirectDescription, "headers": map[string]any{
				"Location":   map[string]any{"required": true, "schema": text(1, 2048)},
				"Set-Cookie": map[string]any{"description": cookieDescription, "schema": text(1, 8192)},
			}}
			if !missing(c.Signin.Popup) {
				replayed := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"enum": []string{"conflict", "replayed"}}}}
				responses["409"] = map[string]any{"description": "replayed: a popup transaction that was already completed, refused or denied; no page, session or credential is returned.", "content": map[string]any{"application/json": map[string]any{"schema": replayed}}}
				responses["200"] = map[string]any{"description": "Popup-mode signin only: a bounded no-store HTML page, without cookies, redirect or exchange, whose single CSP-hashed static script posts {type, channel, result} or {type, channel, error:\"denied\"} to the opener at exactly the configured origin, or, only when there is no opener or postMessage threw, on a same-origin BroadcastChannel named after the channel (same-origin deployments only), then closes. Openers must check event.origin and event.source. result is the sealed popup result for popup-complete; no provider error text, token, session or identity appears in the page.", "headers": map[string]any{"Content-Security-Policy": map[string]any{"required": true, "schema": map[string]any{"const": popupPageCSP}}}, "content": map[string]any{"text/html": map[string]any{"schema": text(1, popupPageLimit)}}}
			}
		}
		if c.Provider.ResponseMode == "form_post" {
			definition["description"] = "Form_post explicit-self linking callback for the configured form_post provider. The form-post callback proved the link transaction's one-use correlation, recorded its single receipt and answered 303 here with the sealed provider form in the " + formPostLinkResultCookie + " cookie; the browser arrives with that cookie and its session cookie and no query. Shared provider/IP admission precedes native completion, which opens the sealed result for this tenant and provider, refuses it once expired (at most a minute after the POST), requires the form's state to name the same received transaction, proves the front-channel ID token before the code is exchanged, and links through the query callback's path: the session must own the transaction and the commit fences it. Completing a committed link again replays it. No state, code or provider parameter, idempotency header or fresh session lookup. Linking never issues a session."
			definition["parameters"] = []any{}
			definition["security"] = []any{map[string]any{schemeName: []string{}, "SocialFormPostLinkResult": []string{}}}
			responses["303"].(map[string]any)["description"] = "Committed linking redirects to the original allowlisted success callback; a terminal provider refusal redirects to the original allowlisted error callback without an identity. No session cookie is issued."
			clearing := map[string]any{"description": "Deletion of the " + formPostLinkResultCookie + " cookie, on every response including refusals.", "schema": text(1, 512)}
			responses["303"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"] = clearing
			for _, code := range []string{"400", "403", "409", "429", "503"} {
				responses[code].(map[string]any)["headers"] = map[string]any{"Set-Cookie": clearing}
			}
			responses["429"].(map[string]any)["headers"].(map[string]any)["Retry-After"] = map[string]any{"description": "Known provider/IP denial: bounded ceiling seconds.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}
		}
		if c.OAuth2 != nil {
			definition["description"] = "Explicitly configured generic OAuth2 code/query/S256 callback. The sole configured provider's exact distinct callback and same-origin UserInfo facts bind native state; inbound data never selects a provider. The iss parameter is forbidden. Original browser, one-use state and native link/signin admission remain required. Only fresh committed signin delivers credentials; replay and denial emit none."
		}
	} else {
		definition["description"] = "Selected cookie/fresh-self linking initiation. Requires exact Origin, X-CSRF-Token, Idempotency-Key and configured provider/scopes. Native admission rechecks original session/credential/factor/policy in its protected transaction. No implicit linking, signup or signin is selected."
		definition["parameters"] = []any{parameter("Origin", "header", true, map[string]any{"const": string(c.Origin)}), parameter("X-CSRF-Token", "header", true, text(43, 43)), parameter("Idempotency-Key", "header", true, text(1, 256))}
		definition["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"provider", "callback", "errorCallback", "scopes", "signupDisabled"}, "properties": map[string]any{"provider": map[string]any{"const": c.Provider.ID}, "callback": map[string]any{"type": "string", "enum": c.CallbackAllowlist}, "errorCallback": map[string]any{"type": "string", "enum": c.CallbackAllowlist}, "scopes": map[string]any{"const": c.Provider.Scopes}, "signupDisabled": map[string]any{"const": true}}}}}}
		redirect := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"redirectURI", "transactionID", "expiresAt"}, "properties": map[string]any{"redirectURI": text(1, 16384), "transactionID": text(1, 128), "expiresAt": map[string]any{"type": "string", "format": "date-time"}}}
		responses["200"] = response(redirect)
		if c.Provider.ResponseMode == "form_post" {
			definition["description"] = definition["description"].(string) + " The configured provider answers with form_post: the response also sets the one-transaction correlation in the Secure, HttpOnly, host-only, SameSite=None frontchannel cookie scoped to the form_post callback path, for at most five minutes and never renewed; the session cookie never reaches the provider's cross-site POST."
			responses["200"].(map[string]any)["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "The frontchannel correlation cookie for this link transaction.", "schema": text(1, 512)}}
		}
		if c.LinkTokenMode {
			body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			body["properties"].(map[string]any)["mode"] = map[string]any{"const": "token", "description": "Direct-token link start for a signed-in platform client: returns one-use state and nonce instead of a provider redirect. Only link-token completes it; the callback refuses it. Null and every other value are refused."}
			token := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"state", "nonce", "transactionID", "expiresAt"}, "properties": map[string]any{"state": text(43, 43), "nonce": text(43, 43), "transactionID": text(1, 128), "expiresAt": map[string]any{"type": "string", "format": "date-time"}}}
			responses["200"] = response(map[string]any{"oneOf": []any{redirect, token}})
		}
	}
	wire, _ := json.Marshal(definition)
	cookie, _ := c.Cookie.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "Original native browser possession; initiation additionally requires current fresh authority. Callback does not issue or refresh this cookie."})
	schemes := []identityhttp.WireComponent{}
	if !callback || c.Signin == nil || !missing(c.Callback) {
		schemes = append(schemes, identityhttp.WireComponent{Name: schemeName, Definition: scheme})
	}
	if callback && c.Provider.ResponseMode == "form_post" {
		result, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": formPostLinkResultCookie, "description": "Sealed form_post link result set by the form-post callback's 303: Secure, HttpOnly, host-only, SameSite=Lax, Path=/v1/oauth/callback exactly, at most a minute. Usable only with the session that owns its link transaction; never logged."})
		schemes = append(schemes, identityhttp.WireComponent{Name: "SocialFormPostLinkResult", Definition: result})
	}
	return &identityhttp.WireOperation{Definition: wire, SecuritySchemes: append(schemes, signinSchemes...)}
}

func wireSigninStart(c SigninStartConfig) *identityhttp.WireOperation {
	base := wireOperation(Config{Provider: c.Provider, OAuth2: c.OAuth2, Origin: c.Origin, Cookie: c.FlowCookie, CallbackAllowlist: c.CallbackAllowlist}, false)
	var definition map[string]any
	_ = json.Unmarshal(base.Definition, &definition)
	definition["operationId"] = "identity.oauth.signin-start"
	definition["responses"].(map[string]any)["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Known provider/IP denial: bounded ceiling seconds. Retry the original flow and request key.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	definition["description"] = "Explicit existing-account query/S256 OIDC initiation. Reuse the original OAuth preauth flow ID, flow/device cookies and resolved Remember policy for keyed retries. Exact Origin and Idempotency-Key; no current user/session lookup, CSRF alternate, implicit signup or factor fallback. Native state authority authenticates the original browser and configuration before issuing one durable authorization transaction. This response creates no session."
	if c.OAuth2 != nil {
		definition["description"] = "Explicit existing-account generic OAuth2 code/query/S256 initiation. The configured distinct callback and strict same-origin UserInfo profile bind original flow/device custody, scopes and Remember policy. No OIDC nonce, implicit signup or session authority is inferred. Native admission owns one durable authorization transaction; this response issues no session."
	}
	definition["security"] = []any{map[string]any{"SocialSigninStartFlow": []string{}, "SocialSigninStartDevice": []string{}}}
	definition["parameters"] = []any{
		map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"const": string(c.Origin)}},
		map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}},
	}
	schema := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	schema["required"] = []string{"flowID", "provider", "callback", "errorCallback", "scopes", "signupDisabled"}
	properties := schema["properties"].(map[string]any)
	properties["flowID"] = map[string]any{"type": "string", "minLength": 22, "maxLength": 22, "description": "Safe original OAuth preauth locator, not browser possession or a user."}
	properties["remember"] = map[string]any{"type": "boolean", "description": "Omission resolves the configured default. Must match the original flow; retries must not change it. Null denies."}
	success := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	variants := []any{success["schema"]}
	if c.TokenMode {
		properties["mode"] = map[string]any{"const": "token", "description": "Direct-token start for a platform client: returns one-use state and nonce instead of a provider redirect. Only signin-token completes it; the callback refuses it."}
		variants = append(variants, map[string]any{"type": "object", "additionalProperties": false, "required": []string{"state", "nonce", "transactionID", "expiresAt"}, "properties": map[string]any{"state": map[string]any{"type": "string", "minLength": 43, "maxLength": 43}, "nonce": map[string]any{"type": "string", "minLength": 43, "maxLength": 43}, "transactionID": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "expiresAt": map[string]any{"type": "string", "format": "date-time"}}})
	}
	if c.PopupMode {
		popup := map[string]any{"const": "popup", "description": "Popup start: requires popupCommitment and returns the provider redirect for the popup window plus the result channel the opener listens on. Only popup-complete completes it; the callback answers it with the popup result page."}
		if c.TokenMode {
			popup = map[string]any{"enum": []string{"token", "popup"}, "description": "token: direct-token start returning one-use state and nonce, completed only by signin-token. popup: requires popupCommitment and returns the popup redirect and result channel, completed only by popup-complete."}
		}
		properties["mode"] = popup
		properties["popupCommitment"] = map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{43}$", "description": "Only with mode popup: unpadded base64url SHA-256 of the 32-byte acknowledgement the opener draws from crypto.getRandomValues, keeps in memory and reveals only to popup-complete."}
		variants = append(variants, map[string]any{"type": "object", "additionalProperties": false, "required": []string{"redirectURI", "channel", "transactionID", "expiresAt"}, "properties": map[string]any{"redirectURI": map[string]any{"type": "string", "minLength": 1, "maxLength": 16384}, "channel": map[string]any{"type": "string", "minLength": 43, "maxLength": 43}, "transactionID": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "expiresAt": map[string]any{"type": "string", "format": "date-time"}}})
	}
	if len(variants) > 1 {
		success["schema"] = map[string]any{"oneOf": variants}
	}
	encoded, _ := json.Marshal(definition)
	var schemes []identityhttp.WireComponent
	for _, selected := range []struct{ component, name string }{{"SocialSigninStartFlow", "__Host-identity_flow"}, {"SocialSigninStartDevice", "__Host-identity_device"}} {
		wire, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": selected.name, "description": "Original preauth browser custody. Device is non-authenticating correlation; native initiation still verifies current admission."})
		schemes = append(schemes, identityhttp.WireComponent{Name: selected.component, Definition: wire})
	}
	return &identityhttp.WireOperation{Definition: encoded, SecuritySchemes: schemes}
}

func wireSigninToken(c SigninTokenConfig) *identityhttp.WireOperation {
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	secret := func(minimum, maximum int) map[string]any {
		schema := text(minimum, maximum)
		schema["writeOnly"] = true
		return schema
	}
	failed := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"enum": []string{"invalid_request", "denied", "conflict", "rate_limited", "unavailable"}}}}
	response := func(schema any) map[string]any {
		return map[string]any{"description": "No-store result without credential or provider diagnostics.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]map[string]any{}
	for _, code := range []string{"400", "403", "429", "503"} {
		responses[code] = response(failed)
	}
	replayed := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"enum": []string{"conflict", "replayed"}}}}
	conflict := response(replayed)
	conflict["description"] = "replayed: the one-use transaction was already consumed by a committed signin or a refused token under another Idempotency-Key or token. No session or credential is returned; the same key and token replay the original outcome."
	responses["409"] = conflict
	limited := response(failed)
	limited["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Known provider/IP or original-transaction denial: bounded ceiling seconds, not permission to replay a token.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	responses["429"] = limited
	signedIn := response(map[string]any{"type": "object", "additionalProperties": false, "required": []string{"status"}, "properties": map[string]any{"status": map[string]any{"const": "signed_in"}, "replayed": map[string]any{"const": true, "description": "Present only when the same Idempotency-Key and token replay an already committed signin; no cookies accompany it."}}})
	signedIn["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Exactly two separate fields only for a fresh exact committed signin: secure host-only HttpOnly session and readable synchronizer cookies with the original Remember semantics. Replay, denial and unknown outcomes issue neither.", "schema": text(1, 8192)}}
	responses["200"] = signedIn
	if c.MFA {
		mfa := response(map[string]any{"type": "object", "additionalProperties": false, "required": []string{"status", "challengeID", "challengeMethods", "challengeExpiresAt"}, "properties": map[string]any{"status": map[string]any{"const": "mfa_required"}, "replayed": map[string]any{"const": true}, "challengeID": text(22, 22), "challengeMethods": map[string]any{"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": true, "items": map[string]any{"enum": []string{"totp", "recovery-code"}}}, "challengeExpiresAt": map[string]any{"type": "string", "format": "date-time"}}})
		responses["200"] = response(map[string]any{"oneOf": []any{signedIn["content"].(map[string]any)["application/json"].(map[string]any)["schema"], mfa["content"].(map[string]any)["application/json"].(map[string]any)["schema"]}})
		responses["200"]["headers"] = map[string]any{"Set-Cookie": signedIn["headers"].(map[string]any)["Set-Cookie"], "X-MFA-Token": map[string]any{"description": "Reveal-once OAuth MFA continuation proof, only on the exact fresh committed mfa_required outcome. Complete it with X-MFA-Variant: oauth at POST /v1/mfa/totp-verify, or at POST /v1/mfa/recovery-use with this value as the body token and challengeID as continuationID. A replay names the same continuation without it.", "schema": text(32, 4096)}}
	}
	definition := map[string]any{
		"operationId": "identity.oauth.signin-token",
		"description": "Direct-token existing-account signin for the configured generic OIDC provider. A platform client presents the provider ID token it obtained for the nonce of a token-mode signin-start, with that start's state and the exact platform audience. Exact Origin, the original flow/device cookies and exactly one Idempotency-Key are required; no header CSRF, caller nonce, user or callback alternatives. The token is verified only after one-use state reservation against the allowlisted audience, pinned algorithms, bounded clock skew, the transaction nonce and its start time. Account, collision, MFA and policy match the redirect callback. A token that fails verification consumes the transaction with 403 denied. The same key and token replay the original outcome; another key or token for a consumed transaction returns 409 replayed. A redirect-mode transaction is refused.",
		"security":    []any{map[string]any{"SocialSigninTokenFlow": []string{}, "SocialSigninTokenDevice": []string{}}},
		"parameters":  []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"const": string(c.Origin)}}, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": text(1, 256)}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"state", "idToken", "audience"},
			"properties": map[string]any{"state": secret(43, 43), "idToken": map[string]any{"type": "string", "minLength": 1, "maxLength": c.Provider.MaxTokenBytes, "pattern": "^[A-Za-z0-9._-]+$", "writeOnly": true}, "audience": text(1, 1024)},
		}}}},
		"responses": responses,
	}
	encoded, _ := json.Marshal(definition)
	device, _ := c.Device.Cookie.DeletionAttributes()
	var schemes []identityhttp.WireComponent
	for _, selected := range []struct{ component, name, description string }{
		{"SocialSigninTokenFlow", "__Host-identity_flow", "Exact original native preauth possession, not an active session."},
		{"SocialSigninTokenDevice", device.Name, "Original signed browser correlation; not authentication or MFA authority."},
	} {
		scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": selected.name, "description": selected.description})
		schemes = append(schemes, identityhttp.WireComponent{Name: selected.component, Definition: scheme})
	}
	return &identityhttp.WireOperation{Definition: encoded, SecuritySchemes: schemes}
}

func wireLinkToken(c LinkTokenConfig) *identityhttp.WireOperation {
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	failed := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"enum": []string{"invalid_request", "denied", "conflict", "replayed", "rate_limited", "unavailable"}}}}
	response := func(schema any) map[string]any {
		return map[string]any{"description": "No-store result without credential or provider diagnostics.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]map[string]any{}
	for _, code := range []string{"400", "403", "503"} {
		responses[code] = response(failed)
	}
	conflict := response(failed)
	conflict["description"] = "conflict: the verified subject is already linked elsewhere. replayed: the one-use transaction was already consumed by a committed link or a refused token; nothing is linked, start a new transaction."
	responses["409"] = conflict
	limited := response(failed)
	limited["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Known provider/IP or original-transaction denial: bounded ceiling seconds, not permission to replay a token.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	responses["429"] = limited
	responses["200"] = response(map[string]any{"type": "object", "additionalProperties": false, "required": []string{"status", "accountID"}, "properties": map[string]any{"status": map[string]any{"const": "linked"}, "accountID": text(1, 128)}})
	definition := map[string]any{
		"operationId": linkTokenOperation,
		"description": "Direct-token explicit-self account linking for the configured generic OIDC provider. The signed-in platform client presents the provider ID token it obtained for the nonce of its token-mode link-start, with that start's state and the exact platform audience. The same fresh session cookie, its X-CSRF-Token and exactly one Idempotency-Key are required; the same key and token replay the original outcome. No caller nonce, user or callback alternatives. The token is verified only after one-use state reservation against the allowlisted audience, pinned algorithms, bounded clock skew, the transaction nonce and its start time. A token that fails verification consumes the transaction with 403 denied; another key or token for a consumed transaction returns 409 replayed. A redirect-mode transaction is refused. No provider tokens are stored and no session is issued.",
		"security":    []any{map[string]any{"SocialLinkTokenSession": []string{}}},
		"parameters":  []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"const": string(c.Origin)}}, map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text(43, 43)}, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": text(1, 256)}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"state", "idToken", "audience"},
			"properties": map[string]any{"state": map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "writeOnly": true}, "idToken": map[string]any{"type": "string", "minLength": 1, "maxLength": c.Provider.MaxTokenBytes, "pattern": "^[A-Za-z0-9._-]+$", "writeOnly": true}, "audience": text(1, 1024)},
		}}}},
		"responses": responses,
	}
	encoded, _ := json.Marshal(definition)
	cookie, _ := c.Cookie.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "The fresh session that started the token-mode link transaction."})
	return &identityhttp.WireOperation{Definition: encoded, SecuritySchemes: []identityhttp.WireComponent{{Name: "SocialLinkTokenSession", Definition: scheme}}}
}

func wirePopupComplete(c PopupCompleteConfig) *identityhttp.WireOperation {
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	failed := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"enum": []string{"invalid_request", "denied", "conflict", "rate_limited", "unavailable"}}}}
	response := func(schema any) map[string]any {
		return map[string]any{"description": "No-store result without credential or provider diagnostics.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]map[string]any{}
	for _, code := range []string{"400", "403", "503"} {
		responses[code] = response(failed)
	}
	replayed := response(map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"enum": []string{"conflict", "replayed"}}}})
	replayed["description"] = "replayed: the one-use popup transaction was already completed, refused or denied. No session or credential is returned; start a new transaction."
	responses["409"] = replayed
	limited := response(failed)
	limited["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Known provider/IP denial: bounded ceiling seconds.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	responses["429"] = limited
	signedIn := response(map[string]any{"type": "object", "additionalProperties": false, "required": []string{"status"}, "properties": map[string]any{"status": map[string]any{"const": "signed_in"}}})
	signedIn["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Exactly two separate fields only for a fresh exact committed signin: secure host-only HttpOnly session and readable synchronizer cookies with the original Remember semantics. Denial and unknown outcomes issue neither.", "schema": text(1, 8192)}}
	responses["200"] = signedIn
	mfaDescription := " An account the redirect callback refuses is 403 denied, which closes the transaction, then 409 replayed."
	if c.MFA {
		mfaDescription = " An MFA-enrolled user's commit is 200 mfa_required with the reveal-once X-MFA-Token, completed through the oauth http/mfa arms; the closed transaction is then 409 replayed and never repeats the token. Any other account the redirect callback refuses is 403 denied, which closes the transaction, then 409 replayed."
		mfa := response(map[string]any{"type": "object", "additionalProperties": false, "required": []string{"status", "challengeID", "challengeMethods", "challengeExpiresAt"}, "properties": map[string]any{"status": map[string]any{"const": "mfa_required"}, "challengeID": text(22, 22), "challengeMethods": map[string]any{"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": true, "items": map[string]any{"enum": []string{"totp", "recovery-code"}}}, "challengeExpiresAt": map[string]any{"type": "string", "format": "date-time"}}})
		responses["200"] = response(map[string]any{"oneOf": []any{signedIn["content"].(map[string]any)["application/json"].(map[string]any)["schema"], mfa["content"].(map[string]any)["application/json"].(map[string]any)["schema"]}})
		responses["200"]["headers"] = map[string]any{"Set-Cookie": signedIn["headers"].(map[string]any)["Set-Cookie"], "X-MFA-Token": map[string]any{"description": "Reveal-once OAuth MFA continuation proof, only on the fresh committed mfa_required outcome. Complete it with X-MFA-Variant: oauth at POST /v1/mfa/totp-verify, or at POST /v1/mfa/recovery-use with this value as the body token and challengeID as continuationID.", "schema": text(32, 4096)}}
	}
	definition := map[string]any{
		"operationId": popupCompleteOperation,
		"description": "Completes a popup-mode signin for the opener window. The opener presents the channel and sealed result its popup page posted to it, and the acknowledgement secret whose SHA-256 it sent to signin-start. Exact Origin and the original flow/device cookies are required; Idempotency-Key, header CSRF and query are refused. The sealed result opens only under this tenant, channel and provider, and the acknowledgement is checked before the transaction is reserved, so a wrong one is 403 denied and leaves the transaction intact. Reservation, exchange, account, collision, MFA and policy then match the redirect callback. A completed, refused or denied transaction is 409 replayed. A redirect-mode or token-mode transaction is refused." + mfaDescription + " Admission is the provider/IP budget only, since the transaction is unknown until the result opens. The sealed result is usable exactly as long as its transaction. Openers accept the popup's message only when event.origin is exactly this origin and event.source is their popup, and check its channel.",
		"security":    []any{map[string]any{"SocialPopupCompleteFlow": []string{}, "SocialPopupCompleteDevice": []string{}}},
		"parameters":  []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"const": string(c.Origin)}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"channel", "result", "acknowledgement"},
			"properties": map[string]any{"channel": text(43, 43), "result": map[string]any{"type": "string", "minLength": 1, "maxLength": oauth.MaxEncryptedIdentityResultBytes, "pattern": "^[A-Za-z0-9_-]+$"}, "acknowledgement": map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{43}$", "writeOnly": true}},
		}}}},
		"responses": responses,
	}
	encoded, _ := json.Marshal(definition)
	device, _ := c.Device.Cookie.DeletionAttributes()
	var schemes []identityhttp.WireComponent
	for _, selected := range []struct{ component, name, description string }{
		{"SocialPopupCompleteFlow", "__Host-identity_flow", "Exact original native preauth possession, not an active session."},
		{"SocialPopupCompleteDevice", device.Name, "Original signed browser correlation; not authentication or MFA authority."},
	} {
		scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": selected.name, "description": selected.description})
		schemes = append(schemes, identityhttp.WireComponent{Name: selected.component, Definition: scheme})
	}
	return &identityhttp.WireOperation{Definition: encoded, SecuritySchemes: schemes}
}

// callbackMFAHandoffWire is the extra 303 outcome of a redirect or form-post
// callback with MFAHandoff selected.
const callbackMFAHandoffWire = " With the OAuth MFA handoff selected, an MFA-enrolled user's signin instead redirects to the original callback with status=mfa_required, challengeID, challengeMethods (space-separated) and challengeExpiresAt in the query, and issues no session: the fresh commit sets only the " + MFAHandoffCookie + " cookie (Secure, HttpOnly, host-only, SameSite=Lax, Path=" + MFAHandoffPath + ", Max-Age at most the challenge expiry) holding the one-time continuation bearer, which never appears in the URL or body. A replayed challenge adds replayed=true and sets no cookie. Complete it from the same browser with X-MFA-Variant: oauth at POST /v1/mfa/totp-verify or /v1/mfa/recovery-use, omitting token; every answer there clears the cookie. The cookie's __Secure- prefix with the narrow path keeps the bearer off every other request; a sibling subdomain could toss a same-named cookie, which can only deny this browser's completion, never sign anyone in."

// callbackMFAHandoffCookieWire is the extra Set-Cookie field of that outcome.
const callbackMFAHandoffCookieWire = " With the OAuth MFA handoff selected, an MFA-enrolled user's fresh signin sets only the " + MFAHandoffCookie + " cookie described above instead of the session and synchronizer cookies."

func wireFormPostCallback(c FormPostCallbackConfig) *identityhttp.WireOperation {
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	failed := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"enum": []string{"invalid_request", "denied", "conflict", "rate_limited", "unavailable"}}}}
	response := func(schema any) map[string]any {
		return map[string]any{"description": "No-store result without credential or provider diagnostics.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{}
	for _, code := range []string{"400", "403", "409", "503"} {
		responses[code] = response(failed)
	}
	limited := response(failed)
	limited["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Known provider/IP or original-transaction denial: bounded ceiling seconds, not permission to resubmit a code.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	responses["429"] = limited
	redirectDescription, cookieDescription := "Original allowlisted redirect. A provider denial redirects to the error callback without credentials. Only a fresh exact committed signin emits the secure host-only HttpOnly session cookie and the readable synchronizer cookie with original Remember semantics. The frontchannel flow cookie is cleared.", "Separate fields: on a fresh signin the session and synchronizer cookies, and on every delivered outcome the frontchannel flow cookie deletion."
	if c.MFAHandoff {
		redirectDescription += callbackMFAHandoffWire
		cookieDescription = "Separate fields: on a fresh signin the session and synchronizer cookies, or for an MFA-enrolled user only the " + MFAHandoffCookie + " cookie described above; and on every delivered outcome the frontchannel flow cookie deletion."
	}
	responses["303"] = map[string]any{"description": redirectDescription, "headers": map[string]any{
		"Location":   map[string]any{"required": true, "schema": text(1, 2048)},
		"Set-Cookie": map[string]any{"description": cookieDescription, "schema": text(1, 8192)},
	}}
	success := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"code", "id_token", "state", "iss"}, "properties": map[string]any{"code": map[string]any{"type": "string", "minLength": 1, "maxLength": c.Provider.MaxCodeBytes, "writeOnly": true}, "id_token": map[string]any{"type": "string", "minLength": 5, "maxLength": c.Provider.MaxTokenBytes, "writeOnly": true}, "state": text(43, 43), "iss": map[string]any{"const": c.Provider.Issuer}, "user": map[string]any{"type": "string", "maxLength": 4096, "description": "Provider first-login extension; bounded and discarded."}}}
	denial := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error", "state", "iss"}, "properties": map[string]any{"error": text(1, 256), "error_description": text(0, 1024), "error_uri": text(1, 2048), "state": text(43, 43), "iss": map[string]any{"const": c.Provider.Issuer}}}
	description := "OAuth 2.0 Form Post Response Mode callback for the configured form_post OIDC provider, existing-account signin only. The provider's page POSTs exactly one closed variant: success with code, id_token, state and the RFC 9207 iss, or error with error, state and iss. Origin must be exactly the provider issuer's origin; the original browser is proved by the path-scoped SameSite=None frontchannel cookie holding the one-transaction correlation the form_post signin-start issued; a flow bearer there is a definite 403, and the device bound at that start is used. No Idempotency-Key, header CSRF, query or caller device. After one-use state reservation and before the code is exchanged, the front-channel ID token is proved: issuer, signature, audience, azp, the transaction nonce, time, subject and c_hash over the code; an unproven token, or an exchanged identity with another subject, is a definite 403 that closes the transaction. Account, collision, MFA and policy match the query callback."
	if !missing(c.Link) {
		description += " Explicit links: when the state names a form_post link transaction, provider/IP admission precedes attribution by that transaction's own correlation, and nothing is exchanged here. The single receipt is recorded by compare-and-set after the exact form is sealed, so a second POST for the transaction is a definite 403; a form too large to seal is refused without spending the transaction. The response is a 303 to GET /v1/oauth/callback that sets the sealed result in the " + formPostLinkResultCookie + " cookie (Secure, HttpOnly, host-only, SameSite=Lax, Path=/v1/oauth/callback exactly, at most a minute) and clears the frontchannel cookie; the session-bearing browser completes the link there. If the request ends after the receipt is recorded but before the 303 is sent, the answer is 503 and the transaction is spent: the browser restarts the link."
		if missing(c.Complete) {
			description = strings.Replace(description, "existing-account signin only", "explicit account links only; signin transactions are a definite 403", 1)
		}
		redirectDescription += " A link transaction redirects to GET /v1/oauth/callback."
		cookieDescription += " For a link transaction: the sealed result cookie and the frontchannel flow cookie deletion."
		responses["303"] = map[string]any{"description": redirectDescription, "headers": map[string]any{
			"Location":   map[string]any{"required": true, "schema": text(1, 2048)},
			"Set-Cookie": map[string]any{"description": cookieDescription, "schema": text(1, 8192)},
		}}
	}
	definition := map[string]any{
		"operationId": formPostCallbackOperation,
		"description": description,
		"security":    []any{map[string]any{"SocialFormPostFrontchannel": []string{}}},
		"parameters":  []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 1024}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/x-www-form-urlencoded": map[string]any{"schema": map[string]any{"oneOf": []any{success, denial}}}}},
		"responses":   responses,
	}
	encoded, _ := json.Marshal(definition)
	frontchannel, _ := session.NewFrontchannelCookiePolicy(formPostCallbackPath)
	cookie, _ := frontchannel.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "One-transaction form_post correlation, never the flow bearer, in a Secure, HttpOnly, host-only, SameSite=None cookie scoped to the form_post callback path, issued by the form_post signin-start; at most five minutes, never renewed."})
	return &identityhttp.WireOperation{Definition: encoded, SecuritySchemes: []identityhttp.WireComponent{{Name: "SocialFormPostFrontchannel", Definition: scheme}}}
}

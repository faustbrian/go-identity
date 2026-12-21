package oauthserverhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func humanAuthorizationWire(action, cookieName, issuer string, profile humanAuthorizationProfile) *identityhttp.WireOperation {
	text := func(maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	secret := func() map[string]any {
		return map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"}
	}
	parameter := func(name, channel string, required bool, schema any) any {
		return map[string]any{"name": name, "in": channel, "required": required, "schema": schema}
	}
	login := object([]string{"outcome"}, map[string]any{"outcome": map[string]any{"const": "login_required"}})
	continuation := secret()
	continuation["readOnly"] = true
	outcomes := []string{"consent_required", "fresh_authentication_required"}
	if profile.selection != nil {
		outcomes = append(outcomes, "account_selection_required")
	}
	interaction := object([]string{"outcome", "continuation", "expires_at"}, map[string]any{
		"outcome": map[string]any{"type": "string", "enum": outcomes}, "continuation": continuation,
		"expires_at": map[string]any{"type": "string", "format": "date-time"},
	})
	success := any(interaction)
	clientSelection := "Explicit confidential human code/S256 browser profile."
	if profile.public {
		clientSelection = "Explicit managed public human code/S256 browser profile."
	}
	definition := map[string]any{
		"operationId": "identity.oauth-server." + action,
		"description": clientSelection + " The native service owns current session and client authority, forced consent, original protected continuation, code/PKCE and exact registered RP redirect. No UI, provider callback, body-selected tenant/subject, Idempotency-Key, alternative bearer, token issuance or automatic recovery. Unknown/historical outcomes reveal no material. Every response is bounded and no-store.",
		"security":    []any{map[string]any{"OAuthHumanSessionCookie": []string{}}},
	}
	method := "POST"
	if action == "authorize" {
		method = "GET"
		success = map[string]any{"oneOf": []any{login, interaction}}
		prompt := map[string]any{"const": "consent"}
		promptDescription := "Consent uses the native interaction. Missing or inactive current sessions return login_required unless the selected native no-interaction rule applies."
		prompts := []string{"consent"}
		if profile.silent {
			prompts = append(prompts, "none")
			promptDescription += " For prompt=none openid is mandatory; the native owner can return only an empty redirect with a fresh code or login_required/consent_required. No interaction is issued and approval is not renewed."
		}
		if profile.fresh {
			prompts = append(prompts, "login", "login consent", "consent login")
			promptDescription += " For prompt=login or the selected login/consent pair in either order, openid is mandatory and a current browser session receives the original native fresh-authentication continuation, not a code. The combined pair retains protected explicit approval."
		}
		if profile.selection != nil {
			prompts = append(prompts, "select_account")
			promptDescription += " Standalone select_account requires the original account-set browser cookie and ordinary session; it retains an account_selection_required continuation. Subject policy remains owned by the selected native issuer. Combined selection prompts are not selected."
			if profile.selection.immediateFreshness {
				promptDescription += " The selected max_age=0 combination additionally requires genuine new same-account authentication for the chosen member, without replacing the original actor."
				if profile.selection.positiveMaximumAge {
					promptDescription += " Positive max_age uses the actual selected member's original authentication while within its age, and requires genuine new same-account authentication only when expired. The original proof-derived deadline is rechecked in protected Work."
				} else {
					promptDescription += " Positive age is not selected."
				}
			} else {
				promptDescription += " Selection with max_age is not selected."
			}
		}
		if len(prompts) == 1 {
			promptDescription = "Exactly prompt=consent is selected; absent/default/login/none prompts do not select cached approval. Missing or inactive current sessions return login_required."
		} else {
			prompt = map[string]any{"type": "string", "enum": prompts}
		}
		if profile.humanCodeSource {
			promptDescription = "For openid requests, exactly prompt=consent is required and uses the native OpenID interaction. Without openid, only configured human-code exchange clients are selected: prompt, nonce and max_age must be absent, and the native OAuth-only owner returns login_required or a fresh consent_required interaction, never an immediate code."
		}
		definition["description"] = definition["description"].(string) + " Standard top-level HTTPS navigation binds the trusted issuer destination and tenant; sender Origin may be absent, but if supplied must equal the issuer. " + promptDescription + " GET has no body, Content-Type or synchronizer header; Referer is not authority."
		definition["security"] = []any{map[string]any{}, map[string]any{"OAuthHumanSessionCookie": []string{}}}
		definition["parameters"] = []any{
			parameter("response_type", "query", true, map[string]any{"const": "code"}), parameter("client_id", "query", true, text(128)),
			parameter("redirect_uri", "query", true, text(2048)), parameter("resource", "query", true, text(2048)), parameter("scope", "query", true, text(1024)),
			parameter("state", "query", false, map[string]any{"type": "string", "maxLength": 1024}), parameter("code_challenge", "query", true, secret()),
			parameter("code_challenge_method", "query", true, map[string]any{"const": "S256"}), parameter("prompt", "query", !profile.humanCodeSource, prompt),
			parameter("nonce", "query", false, text(256)), parameter("max_age", "query", false, map[string]any{"type": "integer", "minimum": 0, "maximum": 4294967295}),
			parameter("Origin", "header", false, map[string]any{"const": issuer}),
		}
	} else {
		definition["description"] = definition["description"].(string) + " The original current host cookie, exact issuer Origin and X-CSRF-Token are mandatory. The synchronizer follows the original active session state, not an independent age. The closed JSON decision resumes only the original opaque continuation; omitted scopes preserve its original ceiling. A native code/denial Location becomes an empty 303 response, never a reconstructed redirect."
		if profile.fresh {
			definition["description"] = definition["description"].(string) + " If fresh authentication is required, submit the genuinely new password session and its synchronizer. An earlier session returns login_required without replacing the original interaction."
		}
		csrf := secret()
		csrf["writeOnly"] = true
		definition["parameters"] = []any{parameter("Origin", "header", true, map[string]any{"const": issuer}), parameter("X-CSRF-Token", "header", true, csrf)}
		inputContinuation := secret()
		inputContinuation["writeOnly"] = true
		body := object([]string{"client_id", "continuation", "approve"}, map[string]any{
			"client_id": text(128), "continuation": inputContinuation, "approve": map[string]any{"type": "boolean"},
			"scopes": map[string]any{"type": "array", "minItems": 1, "maxItems": 16, "uniqueItems": true, "items": text(128)},
		})
		var bodySchema any = body
		if profile.selection != nil {
			choice := object([]string{"client_id", "continuation", "approve", "selection_slot", "selection_session_id"}, map[string]any{
				"client_id": text(128), "continuation": inputContinuation, "approve": map[string]any{"const": true},
				"scopes":         map[string]any{"type": "array", "minItems": 1, "maxItems": 16, "uniqueItems": true, "items": text(128)},
				"selection_slot": map[string]any{"type": "integer", "minimum": 1, "maximum": 8}, "selection_session_id": text(128),
			})
			bodySchema = map[string]any{"oneOf": []any{body, choice}}
			definition["parameters"] = append(definition["parameters"].([]any), parameter("X-Account-Set-Target-CSRF", "header", false, csrf))
			definition["description"] = definition["description"].(string) + " Selection additionally requires the exact original account-set browser cookie, the chosen existing slot cookie, its independent X-Account-Set-Target-CSRF and both selection locators. Locators are not identity or receipt authority. The native owner commits SelectActive with an original-flow server key and rechecks both members in the original one-use OAuth Work."
			if profile.selection.immediateFreshness {
				definition["parameters"] = append(definition["parameters"].([]any),
					parameter("X-Account-Set-Actor-Slot", "header", false, map[string]any{"type": "string", "pattern": "^[1-8]$"}),
					parameter("X-Account-Set-Reauthentication-CSRF", "header", false, csrf))
				definition["description"] = definition["description"].(string) + " For retained select_account+max_age=0, genuine password sign-in supplies a new same-account target host cookie. X-Account-Set-Actor-Slot routes the original actor's existing slot cookie, not an account ID or authority; X-CSRF-Token remains that original actor's synchronizer. X-Account-Set-Reauthentication-CSRF independently binds the new target session; the enrolled target slot and X-Account-Set-Target-CSRF remain mandatory. Missing or old new-authentication proof returns login_required without changing the pending grant."
				if profile.selection.positiveMaximumAge {
					definition["description"] = definition["description"].(string) + " For selected positive max_age, an enrolled member within its original proof-derived age needs no new sign-in or reauthentication headers. Only expired selected authentication requires the same genuine new-session custody; neither A's age nor a new token/session issuance renews the selected proof's deadline."
				}
			}
		}
		definition["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": bodySchema}}}
	}
	errorCodes := []string{"invalid_request", "invalid_client", "invalid_grant", "invalid_scope", "unsupported_grant_type", "temporarily_unavailable", "origin_or_csrf_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "unavailable"}
	if (profile.fresh || profile.selection != nil && profile.selection.immediateFreshness) && action == "continue" {
		errorCodes = append(errorCodes, "login_required")
	}
	errorSchema := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": errorCodes}})
	responses := map[string]any{"200": map[string]any{"description": "Closed no-store interaction; no subject/session/command identifiers.", "content": map[string]any{"application/json": map[string]any{"schema": success}}}}
	for _, status := range []string{"400", "401", "403", "404", "405", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Bounded no-store denial without input credentials, native identifiers or diagnostics.", "content": map[string]any{"application/json": map[string]any{"schema": errorSchema}}}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": method}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	if action == "continue" {
		responses["303"] = map[string]any{"description": "Empty no-store native authorized RP redirect, including original issuer/state and exactly a code or denial.", "headers": map[string]any{"Location": map[string]any{"required": true, "schema": text(16384)}}}
	} else if action == "authorize" && profile.silent {
		responses["303"] = map[string]any{"description": "Empty no-store native silent RP redirect with original issuer/state and a fresh code or closed no-interaction error.", "headers": map[string]any{"Location": map[string]any{"required": true, "schema": text(16384)}}}
	}
	definition["responses"] = responses
	wire, _ := json.Marshal(definition)
	out := &identityhttp.WireOperation{Definition: wire}
	if action == "authorize" {
		scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookieName, "description": "Exactly the selected ordinary secure HttpOnly host-session cookie. Native current human-session authority and protected synchronizer checks remain mandatory; no Authorization/bearer fallback."})
		out.SecuritySchemes = []identityhttp.WireComponent{{Name: "OAuthHumanSessionCookie", Definition: scheme}}
	}
	if profile.prelogin != nil {
		out = authorizationPreloginHumanWire(out, action)
	}
	return out
}

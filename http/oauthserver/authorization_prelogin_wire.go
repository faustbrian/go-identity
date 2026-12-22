package oauthserverhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

func authorizationPreloginObject(required []string, properties map[string]any) map[string]any {
	return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
}

func authorizationPreloginContextSchema() map[string]any {
	return map[string]any{"type": "string", "minLength": 1, "maxLength": 16384, "writeOnly": true}
}

func authorizationPreloginFlowScheme() identityhttp.WireComponent {
	wire, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": session.OAuthAuthorizationPreAuthCookieName})
	return identityhttp.WireComponent{Name: "OAuthAuthorizationFlowCookie", Definition: wire}
}

func authorizationPreloginHumanWire(wire *identityhttp.WireOperation, action string) *identityhttp.WireOperation {
	var definition map[string]any
	if err := json.Unmarshal(wire.Definition, &definition); err != nil || definition == nil {
		//glippy:ignore lifecycle/no-process-control -- the definition is this package's own json.Marshal output; a non-object is a programming error that previously panicked on the nil map write
		panic("oauthserver: generated human authorization wire definition is not a JSON object")
	}
	definition["description"] = definition["description"].(string) + " Explicit signed prelogin selection: an anonymous managed-client authorize call commits one original five-minute OAuth flow before returning its signed authorize_context and separate host cookie. Configured legacy clients retain the bare login_required response. Login does not renew either. POST continue may instead supply exactly client_id and authorize_context with the original flow cookie and the genuine issuer session/CSRF. This consumes the original flow atomically into the existing consent interaction; it never creates a session or substitutes consent approval."
	client := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	if action == "authorize" {
		responses := definition["responses"].(map[string]any)
		success := responses["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		context := authorizationPreloginContextSchema()
		delete(context, "writeOnly")
		context["readOnly"] = true
		signedLogin := authorizationPreloginObject([]string{"outcome", "authorize_context", "expires_at"}, map[string]any{
			"outcome": map[string]any{"const": "login_required"}, "authorize_context": context,
			"expires_at": map[string]any{"type": "string", "format": "date-time"},
		})
		success["oneOf"] = append(success["oneOf"].([]any), signedLogin)
		definition["security"] = []any{map[string]any{}, map[string]any{"OAuthHumanSessionCookie": []string{}}}
	} else {
		content := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
		original := content["schema"]
		resume := authorizationPreloginObject([]string{"client_id", "authorize_context"}, map[string]any{"client_id": client, "authorize_context": authorizationPreloginContextSchema()})
		content["schema"] = map[string]any{"oneOf": []any{original, resume}}
		definition["security"] = []any{map[string]any{"OAuthHumanSessionCookie": []string{}}, map[string]any{"OAuthHumanSessionCookie": []string{}, "OAuthAuthorizationFlowCookie": []string{}}}
	}
	wire.Definition, _ = json.Marshal(definition)
	return wire
}

func authorizationPreloginDisplayWire() *identityhttp.WireOperation {
	client := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	definition, _ := json.Marshal(map[string]any{
		"operationId": authorizationPreloginDisplayOperation,
		"description": "Explicit prelogin display only. The original signed context is carried in X-OAuth-Authorize-Context, never URL query, and requires the separate original flow cookie. The native owner checks exact current client/request, issued state and original expiry. The result is only client_id, never owner, class, redirect, resource, scopes or a grant. Unknown, consumed, expired or unbound custody returns no projection; every response is no-store.",
		"parameters":  []any{map[string]any{"name": "clientID", "in": "query", "required": true, "schema": client}},
		"security":    []any{map[string]any{"OAuthAuthorizationFlowCookie": []string{}, "OAuthAuthorizationContextHeader": []string{}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "Minimal prelogin display projection.", "content": map[string]any{"application/json": map[string]any{"schema": authorizationPreloginObject([]string{"client_id"}, map[string]any{"client_id": client})}}},
			"400": map[string]any{"description": "Bounded invalid or unbound context/cookie/client."},
			"403": map[string]any{"description": "HTTPS or origin denied."},
			"404": map[string]any{"description": "Not found."}, "405": map[string]any{"description": "Method denied."},
			"421": map[string]any{"description": "Misdirected issuer/tenant."}, "429": map[string]any{"description": "Shared auth budget denied."},
			"503": map[string]any{"description": "Owning authority/admission unavailable."},
		},
	})
	header, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "header", "name": authorizationContextHeader, "description": "Exactly one original signed authorize context; never a bearer access token."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{authorizationPreloginFlowScheme(), {Name: "OAuthAuthorizationContextHeader", Definition: header}}}
}

package oauthserverhttp

import (
	"encoding/json"
	"slices"

	identityhttp "github.com/faustbrian/go-identity/http"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

type oidcUserInfoClaims uint8

const (
	oidcSubjectOnly oidcUserInfoClaims = iota
	oidcEmailClaims
	oidcNameClaim
	oidcPhoneClaims
)

func oidcReadWire(action string, metadata oidc.Discovery, claims oidcUserInfoClaims) *identityhttp.WireOperation {
	text := func() any { return map[string]any{"type": "string", "minLength": 1} }
	object := func(required []string, fields map[string]any) any {
		value := map[string]any{"type": "object", "additionalProperties": false, "properties": fields}
		if len(required) != 0 {
			value["required"] = required
		}
		return value
	}
	var success any
	switch action {
	case "discovery-oidc":
		// Discovery has no request-time policy inputs. The native immutable
		// projection itself binds every advertised field without another catalog.
		success = map[string]any{"const": metadata}
	case "jwks":
		key := object([]string{"kty", "crv", "use", "alg", "kid", "x", "y"}, map[string]any{"kty": text(), "crv": text(), "use": text(), "alg": text(), "kid": text(), "x": text(), "y": text()})
		success = object([]string{"keys"}, map[string]any{"keys": map[string]any{"type": "array", "items": key}})
	case "userinfo":
		success = object([]string{"sub"}, map[string]any{"sub": text()})
		switch claims {
		case oidcEmailClaims:
			withEmail := object([]string{"sub", "email", "email_verified"}, map[string]any{
				"sub": text(), "email": text(), "email_verified": map[string]any{"type": "boolean"},
			})
			success = map[string]any{"oneOf": []any{success, withEmail}}
		case oidcNameClaim:
			withName := object([]string{"sub", "name"}, map[string]any{"sub": text(), "name": text()})
			success = map[string]any{"oneOf": []any{success, withName}}
		case oidcPhoneClaims:
			withPhone := object([]string{"sub", "phone_number", "phone_number_verified"}, map[string]any{
				"sub": text(), "phone_number": text(), "phone_number_verified": map[string]any{"type": "boolean", "const": true},
			})
			success = map[string]any{"oneOf": []any{success, withPhone}}
		}
	}
	errorSchema := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "invalid_token", "insufficient_scope", "temporarily_unavailable", "https_required", "not_found", "method_not_allowed", "misdirected_request", "unavailable"}}})
	responses := map[string]any{}
	for _, status := range []string{"200", "400", "401", "403", "404", "405", "421", "429", "503"} {
		schema := errorSchema
		if status == "200" {
			schema = success
		} else if status == "401" {
			schema = map[string]any{"oneOf": []any{errorSchema, object(nil, map[string]any{})}}
		}
		responses[status] = map[string]any{"description": "Bounded no-store native projection or redacted transport denial.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["401"].(map[string]any)["headers"] = map[string]any{"WWW-Authenticate": map[string]any{"schema": map[string]any{"type": "string", "enum": []string{`Bearer realm="oauth2"`, `Bearer realm="oauth2", error="invalid_token"`}}}}
	responses["403"].(map[string]any)["headers"] = map[string]any{"WWW-Authenticate": map[string]any{"schema": map[string]any{"const": `Bearer realm="oauth2", error="insufficient_scope"`}}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "GET"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	description := "Public HTTPS GET with no query, body, Authorization or Idempotency-Key. The existing shared rate.safe owner admits before the native projection. Ambient cookies confer no authority."
	security := []any{}
	if action == "jwks" {
		description += " Native JWKS publication deliberately records public-key publication before projecting its exact keys; HTTP neither filters, activates nor invents rotation/cache policy."
	} else if action == "userinfo" {
		description = "Exactly one Authorization Bearer header on trusted issuer HTTPS GET; no query, body, client identifier, Basic credentials, Idempotency-Key or session-cookie fallback. Existing issuer protocol IP/tenant admission precedes native bearer-only UserInfo, whose current token/client/grant/consent/signing/session authority and original deadline remain required."
		switch {
		case claims == oidcEmailClaims:
			description += " The selected native email profile may also disclose the consented email and its verification status."
		case claims == oidcNameClaim:
			description += " The selected native profile may also disclose the current display name when present and consented."
		case claims == oidcPhoneClaims:
			description += " The selected native phone profile may disclose only the consented verified phone number and a true verification flag."
		case slices.Contains(metadata.SubjectTypesSupported, "pairwise"):
			description += " Only the selected native public or pairwise openid projection is exposed."
		default:
			description += " Only the selected default-subject openid projection is exposed."
		}
		security = []any{map[string]any{"OAuthUserInfoBearer": []string{}}}
	}
	definition, _ := json.Marshal(map[string]any{"operationId": "identity.oauth-server." + action, "description": description, "security": security, "responses": responses})
	wire := &identityhttp.WireOperation{Definition: definition}
	if action == "userinfo" {
		wire.SecuritySchemes = []identityhttp.WireComponent{{Name: "OAuthUserInfoBearer", Definition: []byte(`{"type":"http","scheme":"bearer","description":"Exactly one Authorization header holding a genuine current opaque OAuth access token; no client selector or alternative bearer channel."}`)}}
	}
	return wire
}

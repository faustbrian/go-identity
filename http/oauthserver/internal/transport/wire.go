package transport

import (
	"encoding/json"
	"maps"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
)

// OperationWire projects only the explicitly selected ordinary grant profile.
func OperationWire(action string, first bool, profile TokenGrantProfile) *identityhttp.WireOperation {
	text := func(maximum int) any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	object := func(required []string, fields map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	opaque := func() map[string]any {
		return map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$", "writeOnly": true}
	}
	publicAllowed := profile.acceptsPublicClient(action)
	clientForms := func(required []string, fields map[string]any) []any {
		forms := []any{object(required, fields)}
		if publicAllowed {
			public := maps.Clone(fields)
			public["client_id"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9_.-]+$"}
			forms = append(forms, object(append([]string{"client_id"}, required...), public))
		}
		return forms
	}
	request := object([]string{"token"}, map[string]any{"token": text(2048), "token_type_hint": text(128)})
	result := any(nil)
	selectedExchange := action == "token" && profile == WorkloadExchangeGrantProfile
	selectedAPIKeyExchange := action == "token" && profile.keyedAPIKeyExchange()
	selectedHumanCode := action == "token" && profile.humanCode()
	selectedHumanExchange := action == "token" && profile == ConfidentialCodeAndHumanExchangeGrantProfile
	switch action {
	case "token":
		request = object([]string{"grant_type"}, map[string]any{"grant_type": map[string]any{"const": "client_credentials"}, "scope": text(8192), "resource": text(2048)})
		resultFields := map[string]any{
			"access_token": map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$", "readOnly": true},
			"token_type":   map[string]any{"const": "Bearer"}, "expires_in": map[string]any{"type": "integer", "minimum": 0, "maximum": 300}, "scope": text(8192),
		}
		resultFieldsRequired := []string{"access_token", "token_type", "expires_in", "scope"}
		result = object(resultFieldsRequired, resultFields)
		if selectedHumanCode {
			code := clientForms([]string{"grant_type", "code", "redirect_uri", "code_verifier"}, map[string]any{
				"grant_type": map[string]any{"const": string(oauth.AuthorizationCodeGrant)}, "code": opaque(), "redirect_uri": text(2048),
				"code_verifier": map[string]any{"type": "string", "minLength": 43, "maxLength": 128, "pattern": "^[A-Za-z0-9._~-]+$", "writeOnly": true}, "resource": text(2048),
			})
			refreshForms := clientForms([]string{"grant_type", "refresh_token"}, map[string]any{
				"grant_type": map[string]any{"const": string(oauth.RefreshTokenGrant)}, "refresh_token": opaque(), "scope": text(8192), "resource": text(2048),
			})
			request = map[string]any{"oneOf": append(code, refreshForms...)}
			refresh := opaque()
			delete(refresh, "writeOnly")
			refresh["readOnly"] = true
			resultFields["refresh_token"] = refresh
			resultFields["id_token"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 16384, "readOnly": true}
		}
		if selectedHumanExchange {
			variants := []any{request}
			for _, target := range []string{"resource", "audience"} {
				variants = append(variants, object([]string{"grant_type", "subject_token", "subject_token_type", target}, map[string]any{
					"grant_type": map[string]any{"const": string(oauth.TokenExchangeGrant)}, "subject_token": opaque(),
					"subject_token_type": map[string]any{"const": oauth.AccessTokenType}, "requested_token_type": map[string]any{"const": oauth.AccessTokenType},
					"scope": text(8192), target: text(2048),
				}))
			}
			request = map[string]any{"oneOf": variants}
			exchangeResultFields := maps.Clone(resultFields)
			delete(exchangeResultFields, "refresh_token")
			delete(exchangeResultFields, "id_token")
			exchangeResultFields["issued_token_type"] = map[string]any{"const": oauth.AccessTokenType}
			result = map[string]any{"oneOf": []any{result, object(append(resultFieldsRequired, "issued_token_type"), exchangeResultFields)}}
		}
		if selectedExchange {
			variants := []any{request}
			for _, target := range []string{"resource", "audience"} {
				variants = append(variants, object([]string{"grant_type", "subject_token", "subject_token_type", target}, map[string]any{
					"grant_type":         map[string]any{"const": string(oauth.TokenExchangeGrant)},
					"subject_token":      map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$", "writeOnly": true},
					"subject_token_type": map[string]any{"const": oauth.AccessTokenType}, "requested_token_type": map[string]any{"const": oauth.AccessTokenType},
					"scope": text(8192), target: text(2048),
				}))
			}
			request = map[string]any{"oneOf": variants}
			exchangeResultFields := maps.Clone(resultFields)
			exchangeResultFields["issued_token_type"] = map[string]any{"const": oauth.AccessTokenType}
			result = map[string]any{"oneOf": []any{result, object(append(resultFieldsRequired, "issued_token_type"), exchangeResultFields)}}
		}
		if selectedAPIKeyExchange {
			var variants []any
			for _, sourceType := range []string{oauth.APIKeyTokenType, oauth.AccessTokenType} {
				subject := opaque()
				if sourceType == oauth.APIKeyTokenType {
					if profile == LegacyUserAPIKeyExchangeGrantProfile {
						subject = map[string]any{"type": "string", "minLength": 1, "maxLength": 4096, "writeOnly": true,
							"description": "Existing bare UTF-8 key, 1..4096 decoded bytes. The byte limit also applies to multibyte text."}
					} else {
						subject["minLength"], subject["maxLength"], subject["pattern"] = 47, 47, "^idk_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"
					}
				}
				for _, target := range []string{"resource", "audience"} {
					variants = append(variants, object([]string{"grant_type", "subject_token", "subject_token_type", target}, map[string]any{
						"grant_type": map[string]any{"const": string(oauth.TokenExchangeGrant)}, "subject_token": subject,
						"subject_token_type": map[string]any{"const": sourceType}, "requested_token_type": map[string]any{"const": oauth.AccessTokenType},
						"scope": text(8192), target: text(2048),
					}))
				}
			}
			request = map[string]any{"oneOf": variants}
			resultFields["issued_token_type"] = map[string]any{"const": oauth.AccessTokenType}
			result = object(append(resultFieldsRequired, "issued_token_type"), resultFields)
		}
	case "introspect":
		inactive := object([]string{"active"}, map[string]any{"active": map[string]any{"const": false}})
		active := object([]string{"active"}, map[string]any{"active": map[string]any{"const": true}, "client_id": text(128), "sub": text(128), "aud": text(2048), "iss": text(2048), "scope": text(8192), "exp": map[string]any{"type": "integer"}})
		result = map[string]any{"oneOf": []any{inactive, active}}
	case "revoke":
		if publicAllowed {
			request = map[string]any{"oneOf": clientForms([]string{"token"}, map[string]any{"token": opaque(), "token_type_hint": text(128)})}
		}
	}
	// The shared router can deny before the OAuth pipeline. Its transport
	// vocabulary/media remain distinct; the feature must not rewrite them.
	errorSchema := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "invalid_client", "invalid_grant", "invalid_scope", "unsupported_grant_type", "temporarily_unavailable", "https_required", "not_found", "method_not_allowed", "misdirected_request", "unavailable"}}})
	responses := map[string]any{}
	for _, status := range []string{"200", "400", "401", "403", "404", "405", "421", "429", "503"} {
		response := map[string]any{"description": "Bounded no-store OAuth response or shared transport denial; no input credentials, native command identifiers or internal diagnostics."}
		schema := errorSchema
		if status == "200" {
			schema = result
		}
		if schema != nil {
			response["content"] = map[string]any{"application/json": map[string]any{"schema": schema}}
		}
		responses[status] = response
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["401"].(map[string]any)["headers"] = map[string]any{"WWW-Authenticate": map[string]any{"schema": map[string]any{"const": `Basic realm="oauth2"`}}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	excludedExchange := "private/standard exchange"
	exchangeDescription := ""
	profileDescription := "Explicit confidential-workload profile."
	if selectedExchange {
		excludedExchange = "private, human or API-key exchange"
		exchangeDescription = " The selected standard workload exchange accepts opaque access custody from the same Basic client and exactly one resource or audience. The native owner narrows scope and expiry."
	}
	if profile == ModernUserAPIKeyExchangeGrantProfile {
		profileDescription = "Explicit modern USER API-key profile."
		excludedExchange = "legacy, organization, human, workload or private exchange"
		if selectedAPIKeyExchange {
			exchangeDescription = " The selected exchange accepts a modern USER key under its private source type or an opaque access descendant, from an explicitly configured API-key Basic client and exactly one resource or audience. The native owner enforces current source authority and non-expanding lineage, scopes and expiry. Client credentials are not selected."
		}
	}
	if profile == ModernOrganizationAPIKeyExchangeGrantProfile {
		profileDescription = "Explicit modern organization API-key profile."
		excludedExchange = "USER, legacy, human, workload or private exchange"
		if selectedAPIKeyExchange {
			exchangeDescription = " The selected exchange accepts a modern organization key under its private source type or an opaque access descendant, from an explicitly configured API-key Basic client and exactly one resource or audience. The native organization owner enforces current organization source authority and non-expanding lineage, scopes and expiry. No human subject or USER-key fallback is inferred. Client credentials are not selected."
		}
	}
	if profile == LegacyUserAPIKeyExchangeGrantProfile {
		profileDescription = "Explicit legacy USER API-key profile."
		excludedExchange = "modern, organization, human, workload or private exchange"
		if selectedAPIKeyExchange {
			exchangeDescription = " The selected exchange accepts a bare legacy USER key (1..4096 decoded UTF-8 bytes) under its private source type or an opaque access descendant, from an explicitly configured API-key Basic client and exactly one resource or audience. The native owner enforces current source authority and non-expanding lineage, scopes and expiry. Client credentials are not selected."
		}
	}
	forbiddenInputs := "No cookies, Idempotency-Key, body/query client credentials, "
	keyDescription := ""
	if selectedAPIKeyExchange {
		forbiddenInputs = "No cookies, body/query client credentials, "
		keyDescription = " Exactly one original bounded Idempotency-Key is required. Retry an uncertain 503 with the same key and identical intent, never a new key. A committed replay returns 400 invalid_grant without any token; changed intent returns 400 invalid_request."
	}
	description := profileDescription + " Exactly one RFC6749 client_secret_basic header, bounded form-only input and trusted issuer HTTPS origin. Native current-client authentication precedes the shared client rate budget; the final native operation rechecks authority independently. " + forbiddenInputs + excludedExchange + ", code/refresh/device issuance, consumer-written stores or automatic recovery. Inactive introspection exposes only active=false; revocation of an unknown token is non-enumerating native success. Nonfresh/unknown token outcomes disclose no credentials." + keyDescription + exchangeDescription
	if profile == ConfidentialCodeGrantProfile {
		description = "Explicit confidential human code/S256 and refresh profile. Exactly one RFC6749 client_secret_basic header, bounded form-only input and trusted issuer HTTPS origin. Code requires the exact redirect and PKCE verifier and forbids scope; refresh permits only an optional non-expanding scope and resource. Native current-client authentication precedes the shared client rate budget; the final native operation owns current grant authority, code consumption, refresh rotation and OIDC selection. Only fresh known-committed output can reveal access, optional rotated refresh and selected native ID-token custody. No proprietary retry header, body/query client credentials, workload, exchange, device, authorization or UserInfo route is selected. Nonfresh/unknown outcomes disclose no credentials. Independently selected introspection/revocation retain their native client-bound behavior."
	}
	if profile == ConfidentialCodeAndHumanExchangeGrantProfile {
		description = "Explicit confidential human code/S256, refresh and restricted RFC8693 human opaque-access exchange profile. Exactly one RFC6749 client_secret_basic header, bounded form-only input and trusted issuer HTTPS origin. Exchange requires subject_token_type=urn:ietf:params:oauth:token-type:access_token and exactly one resource or audience. Native configured human exchange clients, current authority, source lineage, owner/actor bindings, scope and expiry remain authoritative. Exchange returns only fresh known-committed access custody with issued_token_type; code/refresh retain their ordinary optional refresh and ID-token output. Native current-client authentication precedes the existing token rate budget. No cookies, Idempotency-Key, body/query client credentials, public clients, workload, API-key, private or device grants are selected. Browser authorization and UserInfo require separate explicit composition. Nonfresh/unknown results disclose no credentials. Introspection and revocation remain independent."
	}
	security := []any{map[string]any{"OAuthWorkloadBasic": []string{}}}
	if publicAllowed {
		description = "Managed public and confidential human client profile. Use one Basic Authorization header with no body client_id, or a registered public client_id in the form without Authorization. No secret in the form or URI. The native operation owns current client and grant authority. The public form uses the trusted HTTPS IP budget without charging a Basic client quota. Only fresh known-committed token output reveals credentials."
		security = append(security, map[string]any{})
	}
	definition := map[string]any{
		"operationId": "identity.oauth-server." + action,
		"description": description,
		"security":    security,
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/x-www-form-urlencoded": map[string]any{"schema": request}}},
		"responses":   responses,
	}
	if selectedAPIKeyExchange {
		definition["parameters"] = []any{map[string]any{"name": "Idempotency-Key", "in": "header", "required": true,
			"schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"}}}
	}
	wire, _ := json.Marshal(definition)
	out := &identityhttp.WireOperation{Definition: wire}
	if first {
		scheme := `{"type":"http","scheme":"basic","description":"RFC6749 section2.3.1: form-encode client identifier and secret separately before Basic encoding. Exactly one Authorization header; no alternative credential channels."}`
		if publicAllowed {
			scheme = `{"type":"http","scheme":"basic","description":"For a Basic client, form-encode client identifier and secret separately before Basic encoding. Send exactly one Authorization header with no client_id in the form."}`
		}
		out.SecuritySchemes = []identityhttp.WireComponent{{Name: "OAuthWorkloadBasic", Definition: []byte(scheme)}}
	}
	return out
}

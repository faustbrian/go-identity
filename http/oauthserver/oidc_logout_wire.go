package oauthserverhttp

import (
	"encoding/json"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func oidcLogoutWire(route logoutBrowserRoute) *identityhttp.WireOperation {
	text := func(maximum int) map[string]any { return map[string]any{"type": "string", "maxLength": maximum} }
	secret := func(maximum int) map[string]any {
		schema := text(maximum)
		schema["writeOnly"], schema["minLength"] = true, 1
		return schema
	}
	schema := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	responseHeaders := func(location, deletion bool) map[string]any {
		out := map[string]any{}
		if location {
			out["Location"] = map[string]any{"schema": text(logoutMaximumContinuation + 128)}
		}
		if deletion {
			out["Set-Cookie"] = map[string]any{"schema": text(4096)}
		}
		return out
	}
	responses := map[string]any{"303": map[string]any{"description": "Non-mutating navigation to the issuer confirmation.", "headers": responseHeaders(true, false)}}
	for _, status := range []string{"400", "401", "403", "404", "405", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Bounded local error. No RP redirect or clearing cookies."}
	}
	fields := map[string]any{"id_token_hint": secret(16384), "client_id": text(128), "post_logout_redirect_uri": text(2048), "state": secret(1024)}
	definition := map[string]any{"operationId": route.operation, "responses": responses,
		"description": "The selected issued-hint logout entry point does not mutate any session. Restricted to the trusted issuer HTTPS destination and shared protocol quota."}
	switch {
	case route.confirm:
		fields = map[string]any{"continuation": secret(logoutMaximumContinuation), "csrf": secret(256)}
		definition["description"] = "Explicit same-issuer form submission. The original host session cookie and its matching stored form synchronizer are required; neither the carried hint nor Origin alone authorizes logout."
		definition["parameters"] = []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": text(2048)}}
		definition["security"] = []any{map[string]any{"OAuthHumanSessionCookie": []string{}}}
		responses["303"] = map[string]any{"description": "Fresh acknowledged termination and exact registered RP redirect with original state.", "headers": responseHeaders(true, true)}
		responses["204"] = map[string]any{"description": "Fresh acknowledged termination without an RP redirect.", "headers": responseHeaders(false, true)}
	case route.method == http.MethodGet:
		definition["description"] = definition["description"].(string) + " Supply the RP query with its issued hint or the single opaque continue value. Only a landing with the original cookies renders the same-origin confirmation form."
		var parameters []any
		for _, key := range []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state", "continue"} {
			field := fields[key]
			if key == "continue" {
				field = secret(logoutMaximumContinuation)
			}
			parameters = append(parameters, map[string]any{"name": key, "in": "query", "required": false, "schema": field})
		}
		definition["parameters"] = parameters
		responses["200"] = map[string]any{"description": "Explicit confirmation; no RP parameters are echoed as plaintext.", "content": map[string]any{"text/html": map[string]any{"schema": text(32768)}}}
	}
	if route.method == http.MethodPost {
		required := []string{"id_token_hint"}
		if route.confirm {
			required = []string{"continuation", "csrf"}
		}
		definition["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/x-www-form-urlencoded": map[string]any{"schema": schema(required, fields)}}}
	}
	wire, _ := json.Marshal(definition)
	return &identityhttp.WireOperation{Definition: wire}
}

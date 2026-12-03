package sessionhttp

import (
	"encoding/json"
	"strconv"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// The integration owns these wire schemas beside the concrete projections.
// Domain opaque types and runtime configuration must never become JSON schemas
// through reflection. No origin, host, key or tenant configuration is exported.
func sessionWire(c SignOutConfig, logout bool) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(max int) any { return map[string]any{"type": "string", "minLength": 1, "maxLength": max} }
	boolean := map[string]any{"type": "boolean"}
	date := map[string]any{"type": "string", "format": "date-time"}
	errorSchema := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "origin_denied", "denied", "conflict", "in_progress"}}})
	principal := object([]string{"tenantID", "userID"}, map[string]any{"tenantID": text(256), "userID": text(256)})
	state := object([]string{"id", "issuedAt", "lastActivityAt", "expiresAt", "absoluteExpiresAt"}, map[string]any{"id": text(256), "issuedAt": date, "lastActivityAt": date, "expiresAt": date, "absoluteExpiresAt": date})
	verified := map[string]any{"authenticated": map[string]any{"const": true}, "needsRefresh": boolean, "principal": principal, "session": state, "refreshEligibleAt": date}
	verifiedRequired := []string{"authenticated", "needsRefresh", "principal", "session", "refreshEligibleAt"}
	if !logout && c.Enrichment != nil {
		schema := c.Enrichment.Config.Schema
		fields := make(map[string]any, len(schema.FieldNames))
		for _, name := range schema.FieldNames {
			fields[name] = map[string]any{"type": "string", "maxLength": schema.MaxBytes}
		}
		verified["enrichment"] = object([]string{"schemaVersion", "values"}, map[string]any{
			"schemaVersion": map[string]any{"type": "string", "const": strconv.FormatUint(schema.Version, 10)},
			"values":        object(schema.FieldNames, fields),
		})
		if c.Enrichment.Config.FailurePolicy == session.EnrichmentFail {
			verifiedRequired = append(verifiedRequired, "enrichment")
		}
	}
	readShapes := []any{
		object([]string{"authenticated", "needsRefresh"}, map[string]any{"authenticated": map[string]any{"const": false}, "needsRefresh": map[string]any{"const": false}}),
		object(verifiedRequired, verified),
	}
	if !logout && c.Anonymous != nil {
		guest := object([]string{"recognized", "principal", "session"}, map[string]any{"recognized": map[string]any{"const": true}, "principal": principal, "session": state})
		readShapes = append(readShapes, object([]string{"authenticated", "needsRefresh", "anonymous"}, map[string]any{"authenticated": map[string]any{"const": false}, "needsRefresh": map[string]any{"const": false}, "anonymous": guest}))
	}
	if !logout && c.Transferred != nil {
		readShapes = append(readShapes, object([]string{"authenticated", "needsRefresh", "principal", "session"}, map[string]any{"authenticated": map[string]any{"const": true}, "needsRefresh": map[string]any{"const": false}, "principal": principal, "session": state}))
	}
	success := any(map[string]any{"oneOf": readShapes})
	response := func(schema any) map[string]any {
		return map[string]any{"description": "Credential-free JSON. Cache-Control: no-store; X-Content-Type-Options: nosniff.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	id := "identity.session.get"
	description := "Exact GET; no body, query, trailers or Idempotency-Key. Credentials are optional: absent/inactive returns unauthenticated metadata. No mutation, cookie emission or authority renewal."
	if !logout && c.CompanionCache != nil {
		description = "Exact GET; no body, query, trailers or Idempotency-Key. The original credential remains necessary for authentication; an optional encrypted companion never authenticates alone. Missing or unusable companion state uses bounded primary validation, never stale authority. Successful authenticated reads may emit only the selected companion without reissuing the original credential or renewing its exclusive authoritative validity."
	}
	if !logout && c.Enrichment != nil {
		description += " Optional enrichment is display-only, never principal or authorization data, and can be omitted by the selected failure policy."
	}
	if !logout && c.Anonymous != nil {
		description += " Explicit optional guest cookie is recognized only when the permanent cookie is absent. Both selected cookies are singleton. A present permanent credential never falls back to a guest, including inactivity or failure. Guest metadata is distinct, unprivileged and never authenticated-user or refresh authority."
	}
	if !logout && c.Transferred != nil {
		description += " At the configured transfer target, only a transferred bearer may authenticate; ordinary, guest and cached reads are not fallback. This read never advertises refresh or enrichment."
	}
	statuses := []string{"400", "404", "405", "421", "429", "503"}
	if logout {
		id = "identity.session.signout"
		description = "Exact POST; no query, trailers, client command identity or Idempotency-Key. Content-Type must select strict JSON {} or URL-encoded form, which may be empty. Present security headers/fields are singleton; duplicates and mixed CSRF sources deny. Only confirmed error-free success clears the selected transport. Unknown outcome never retries or clears credentials; original command/recovery remains visible."
		recovery := object([]string{"commandID", "tenantID", "actorID", "actorKind", "operationID"}, map[string]any{"commandID": text(22), "tenantID": text(256), "userID": text(256), "anonymousFlowID": text(256), "actorID": text(256), "actorKind": text(256), "operationID": text(128), "recordID": text(256), "linkMode": map[string]any{"type": "integer", "minimum": 1, "maximum": 3}})
		properties := map[string]any{"signedOut": boolean, "clearBearer": boolean, "commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}, "commandID": text(22), "recovery": recovery, "error": errorSchema["properties"].(map[string]any)["error"]}
		successProperties := map[string]any{}
		for k, v := range properties {
			if k != "error" {
				successProperties[k] = v
			}
		}
		successProperties["signedOut"] = map[string]any{"const": true}
		successProperties["clearBearer"] = map[string]any{"const": c.Transport == session.CredentialBearer}
		successProperties["commitOutcome"] = map[string]any{"type": "string", "enum": []string{"none", "committed"}}
		properties["signedOut"] = map[string]any{"const": false}
		properties["clearBearer"] = map[string]any{"const": false}
		success = object([]string{"signedOut", "clearBearer", "commitOutcome"}, successProperties)
		errorSchema = map[string]any{"oneOf": []any{errorSchema, object([]string{"signedOut", "clearBearer", "commitOutcome", "error"}, properties)}}
		statuses = append(statuses, "403", "409")
	}
	responses := map[string]any{"200": response(success)}
	if !logout {
		responses["200"].(map[string]any)["headers"] = map[string]any{sessionVersionHeader: map[string]any{
			"description": "Exact decimal current version, present only for the authenticated primary session projection. Use as the expectedVersion for an explicitly selected refresh.",
			"schema":      map[string]any{"type": "string", "pattern": "^[1-9][0-9]{0,19}$"},
		}}
	}
	for _, status := range statuses {
		responses[status] = response(errorSchema)
	}
	retry := map[string]any{"description": "Whole seconds until retry admission; no automatic replay.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": retry}
	if logout {
		responses["409"].(map[string]any)["headers"] = map[string]any{"Retry-After": retry}
	}
	schemeName := "SessionBearer"
	scheme := map[string]any{"type": "http", "scheme": "bearer", "description": "Optional single strict Authorization: Bearer credential. Ambient cookies are ignored; no fallback."}
	if c.Transport == session.CredentialCookie {
		cookie, _ := c.Cookie.DeletionAttributes()
		schemeName = "SessionCookie"
		scheme = map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "Optional selected secure host-only cookie. Authorization header is forbidden; no credential fallback."}
	}
	definition := map[string]any{"operationId": id, "description": description, "security": []any{map[string]any{}, map[string]any{schemeName: []string{}}}, "responses": responses}
	if !logout && c.CompanionCache != nil {
		companion, _ := c.CompanionCache.Cookie.DeletionAttributes()
		definition["parameters"] = []any{map[string]any{
			"name": companion.Name, "in": "cookie", "required": false,
			"description": "Optional singleton encrypted companion, used only with the original session cookie. It is not an independent credential; duplicate values deny.",
			"content":     map[string]any{"text/plain": map[string]any{"schema": text(c.CompanionCache.MaximumCookieBytes)}},
		}}
		responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"] = map[string]any{
			"description": "Optional single selected companion on authenticated success only: Secure, HttpOnly, host-only, Path=/, explicit SameSite and Priority=High. Browser-session remember choice omits persistence; persistent expiry is bounded by the original session and five minutes. No original credential reissue; failed cache issuance emits nothing.",
			"schema":      text(c.CompanionCache.MaximumCookieBytes),
		}
	}
	if logout {
		empty := object([]string{}, map[string]any{})
		form := object([]string{}, map[string]any{})
		if c.Transport == session.CredentialCookie {
			token := map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{43}$"}
			form["properties"].(map[string]any)["csrf_token"] = token
			definition["parameters"] = []any{
				map[string]any{"name": "Origin", "in": "header", "required": true, "description": "Exact trusted HTTPS origin; Referer fallback denied. No origin values are exported.", "schema": text(2048)},
				map[string]any{"name": "X-CSRF-Token", "in": "header", "required": false, "description": "Current primary session-bound synchronizer token required when active; optional only for absent/inactive logout. Exactly one header OR form field, never both. No independent maximum-age claim.", "schema": token},
			}
			responses["200"].(map[string]any)["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Exact configured Secure/HttpOnly host-cookie deletion tuple on confirmed success only; no credential disclosure.", "schema": text(4096)}}
			if c.CSRFCookie != nil {
				responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)["description"] = "Separate exact host-cookie deletion fields for the HttpOnly session and selected browser-readable synchronizer cookie, only after confirmed success. Failure and unknown outcome clear neither; no token is accepted from the CSRF cookie as authority."
			}
			if c.CompanionCache != nil {
				header := responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)
				header["description"] = header["description"].(string) + " The selected encrypted companion is also cleared in a separate Secure/HttpOnly host-cookie field with Priority=High only after the same native success. The companion is not signout authority; failure and unknown outcome preserve every selected cookie."
			}
		} else {
			definition["description"] = description + " Bearer mode rejects X-CSRF-Token and csrf_token; ambient cookies confer no authority and are never deleted."
		}
		definition["requestBody"] = map[string]any{"required": false, "description": "JSON object must be {}; form may be empty. Content-Type is mandatory even for an empty form. Only cookie mode permits csrf_token; schema cannot express header/form exclusivity or active-state conditional authority.", "content": map[string]any{"application/json": map[string]any{"schema": empty}, "application/x-www-form-urlencoded": map[string]any{"schema": form}}}
	}
	const accountSetScheme = "SelectedAccountSetContainerCookie"
	if c.AccountSet != nil {
		definition["security"] = append(definition["security"].([]any), map[string]any{accountSetScheme: []string{}})
		definition["description"] = definition["description"].(string) + " At the selected exact HTTPS origin, a sealed container fixes the single original cookie slot from primary account-set state. Missing or inactive selected custody never falls back to ordinary, guest or another account."
		if logout {
			responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)["description"] = "Confirmed selected-account logout clears only the selected host-only slot. Without a selected container, the ordinary configured deletion tuple applies. Failure or unknown outcome clears nothing."
		}
	}
	data, _ := json.Marshal(definition)
	wire := &identityhttp.WireOperation{Definition: data}
	// The shared scheme is declared once, by get. Signout uses its reference.
	if !logout {
		data, _ = json.Marshal(scheme)
		wire.SecuritySchemes = []identityhttp.WireComponent{{Name: schemeName, Definition: data}}
		if c.Anonymous != nil {
			guest, _ := c.Anonymous.Cookie.DeletionAttributes()
			data, _ = json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": guest.Name, "description": "Explicit optional unprivileged guest cookie, used only if the permanent cookie is absent. Never verified-user admission or fallback after permanent validation."})
			wire.SecuritySchemes = append(wire.SecuritySchemes, identityhttp.WireComponent{Name: "AnonymousSessionCookie", Definition: data})
			definition["security"] = []any{map[string]any{}, map[string]any{schemeName: []string{}}, map[string]any{"AnonymousSessionCookie": []string{}}}
		}
		if c.Transferred != nil {
			data, _ = json.Marshal(map[string]any{"type": "http", "scheme": "bearer", "description": "Transfer-only bearer, admitted only at its configured target HTTPS origin."})
			wire.SecuritySchemes = append(wire.SecuritySchemes, identityhttp.WireComponent{Name: "TransferredSessionBearer", Definition: data})
			definition["security"] = append(definition["security"].([]any), map[string]any{"TransferredSessionBearer": []string{}})
		}
		if c.AccountSet != nil {
			data, _ = json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": accountSetBrowserCookieName})
			wire.SecuritySchemes = append(wire.SecuritySchemes, identityhttp.WireComponent{Name: accountSetScheme, Definition: data})
			// The guest branch above may replace the ordinary security list.
			if c.Anonymous != nil {
				definition["security"] = append(definition["security"].([]any), map[string]any{accountSetScheme: []string{}})
			}
		}
		wire.Definition, _ = json.Marshal(definition)
	}
	return wire
}

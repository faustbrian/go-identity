package apikeyhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func operationWire(action string, first, organizations bool) *identityhttp.WireOperation {
	return selectedOperationWire(action, first, organizations, false, false)
}

func selectedOperationWire(action string, first, organizations, organizationMetadata, userMetadata bool) *identityhttp.WireOperation {
	creationMetadata := organizationMetadata || userMetadata
	metadataSchema := creationMetadataSchema()
	if userMetadata {
		metadataSchema = userCreationMetadataSchema()
	}
	text := func(maximum int) any { return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum} }
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	id := text(128)
	permissions := map[string]any{"type": "array", "maxItems": 64, "uniqueItems": true, "items": text(128), "description": "Bytewise sorted, duplicate-free native permission ceiling; each string is at most128 UTF-8 bytes and contains no whitespace/control characters. Empty is an explicit zero-permission ceiling."}
	version := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)}
	expected := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0) - 1, "description": "Exact advanceable unsigned decimal version; fractions, exponent notation and overflow deny."}
	request := object([]string{"keyID", "expectedVersion"}, map[string]any{"keyID": id, "expectedVersion": expected})
	if action == "create" {
		fields := map[string]any{"name": text(128), "permissions": permissions, "expiresAt": map[string]any{"type": "string", "format": "date-time", "description": "Explicit absolute expiry at microsecond precision; native configuration and current authority enforce its lifetime."}}
		if organizations {
			fields["organizationID"] = text(128)
		}
		if creationMetadata {
			fields["metadata"] = metadataSchema
		}
		request = object([]string{"name", "permissions", "expiresAt"}, fields)
		if organizationMetadata && !userMetadata {
			request.(map[string]any)["dependentRequired"] = map[string]any{"metadata": []string{"organizationID"}}
		}
		if userMetadata && organizations && !organizationMetadata {
			request.(map[string]any)["not"] = map[string]any{"required": []string{"metadata", "organizationID"}}
		}
	}
	if action == "update" {
		fields := map[string]any{"keyID": id, "expectedVersion": expected, "name": text(128), "permissions": permissions, "metadata": metadataValueSchema()}
		if organizations {
			fields["organizationID"] = text(128)
		}
		request = object([]string{"keyID", "expectedVersion", "name", "permissions"}, fields)
	}
	errorCode := map[string]any{"type": "string", "enum": []string{"invalid_request", "forbidden", "conflict", "in_progress", "unavailable", "rate_limited", "not_found", "method_not_allowed", "misdirected_request", "retry_horizon_expired"}}
	errorSchema := object([]string{"error"}, map[string]any{"error": errorCode})
	command := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	scope := object([]string{"commandID", "tenantID", "userID", "actorID", "actorKind", "operationID", "recordID"}, map[string]any{"commandID": command, "tenantID": id, "userID": id, "actorID": id, "actorKind": map[string]any{"const": "user"}, "operationID": map[string]any{"const": "identity.apikey." + action}, "recordID": id})
	fields := map[string]any{"committed": map[string]any{"type": "boolean"}, "commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}}, "commandID": command, "recovery": scope, "error": errorCode}
	if action == "update" {
		fields["key"] = metadataRecordSchema()
	} else if action != "delete" {
		fields["key"] = object([]string{"id", "version", "name", "permissions", "expiresAt"}, map[string]any{"id": id, "version": version, "name": text(128), "permissions": permissions, "expiresAt": map[string]any{"type": "string", "format": "date-time"}})
		if creationMetadata && action == "create" {
			fields["key"].(map[string]any)["properties"].(map[string]any)["metadata"] = metadataSchema
		}
		fields["secret"] = map[string]any{"type": "string", "pattern": "^idk_[A-Za-z0-9_-]{43}$", "readOnly": true, "description": "Only original invocation-local proven-committed reveal-once material. Absent on replay/recovery/unknown/failure; never reconstructed."}
	}
	response := object([]string{"committed", "commitOutcome"}, fields)
	responses := map[string]any{}
	for _, status := range []string{"200", "400", "403", "404", "405", "409", "410", "421", "429", "503"} {
		var schema any = map[string]any{"oneOf": []any{errorSchema, response}}
		if status == "200" {
			schema = map[string]any{"allOf": []any{response, map[string]any{
				"required":   []string{"commandID", "recovery"},
				"properties": map[string]any{"committed": map[string]any{"const": true}, "commitOutcome": map[string]any{"const": "committed"}},
				"not":        map[string]any{"required": []string{"error"}},
			}}}
		}
		responses[status] = map[string]any{"description": "Bounded no-store JSON. Retain original request input/key and safe native recovery scope; outcome is not current authority or delivery confirmation.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}, "description": "Known shared rate denial; bounded ceiling seconds, no automatic retry."}}
	definition := map[string]any{"operationId": "identity.apikey." + action, "description": "Opt-in modern self-owned unlimited uncached Narrow API-key management. Exactly one native password session Authorization Bearer and original Idempotency-Key; ambient cookies never provide authority. Exact HTTPS tenant host and transport-derived full client IP; closed JSON, no owner/actor/tenant/configuration/network override. Native current policy and original exclusive15m authentication freshness remain mandatory. Shared IP10/10m and tenant/subject10/10m secret-rate admission is separate from native protected-risk admission. Native owner retains atomic mutation/audit/outbox, zero-overlap rotation, immutable grants/expiry and terminal revocation. Same-key retries disclose original outcome only and cannot reveal a new secret. Unknown or lost response does not authorize replacement issuance; use retained original input/key or direct current-authorized native status recovery. No recovery route or API-key-as-session, organization, legacy, quota or cache profile is selected.", "security": []any{map[string]any{"APIKeyManagementBearer": []string{}}}, "parameters": []any{map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[A-Za-z0-9!#$%&'*+.^_`|~-]+$"}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}}, "responses": responses}
	if organizations {
		definition["description"] = "Opt-in user/organization unlimited uncached Narrow API-key management. An optional organizationID on create selects the independent credential owner, never the authenticated human actor or tenant. Native current membership and permission policy authorize management; creator removal preserves organization keys but denies that human's management. Rotate/delete use the key's immutable actual owner. Exactly one password bearer and original Idempotency-Key, trusted HTTPS host/client IP, shared rate admission, atomic effects and reveal-once/unknown custody remain mandatory. No organization key is a user session; legacy import and status recovery remain direct native operations."
	}
	if organizationMetadata && !userMetadata && action == "create" {
		definition["description"] = definition["description"].(string) + " Explicit organization creation metadata is bound atomically to the original keyed issuance and returned only under current response authority. A metadata field requires organizationID; absent metadata preserves the previous wire and fingerprint. Retry cannot change metadata or reveal again."
	}
	if userMetadata && action == "create" {
		definition["description"] = definition["description"].(string) + " Explicit USER creation metadata is bound atomically to the original keyed self-owned issuance. Organization metadata still requires its separate explicit selection. Omission retains historical intent and wire; an empty object binds empty metadata. Retry cannot change metadata or reveal again. Metadata never selects an owner or grant."
	}
	if action == "update" {
		definition["description"] = "Opt-in strict password-bearer API-key name, permission and bounded metadata replacement. Requires the original Idempotency-Key, exact advanceable record version, nonempty bounded name and an explicit sorted distinct permissions array; empty removes every permission. An optional organizationID is admitted only with organization selection and requires current native member/management authority. The existing fresh proof, tenant/current policy, shared keyed rate.secret and native protected-attempt checks remain mandatory. Optional metadata is a bounded flat string object: omission preserves and an empty object clears. Metadata-only changes advance the record version, never credential authority. No owner, credential, configuration, lineage or expiry replacement, grant expansion, nested metadata or quota edits are accepted. Committed responses contain the original copied safe metadata snapshot, preserving absent legacy expiry; no key secret or digest is generated or revealed. Original unknown recovery bindings do not authorize replacement execution or disclose snapshots. No cookie fallback or recovery route is selected."
	}
	wire, _ := json.Marshal(definition)
	out := &identityhttp.WireOperation{Definition: wire}
	if first {
		out.SecuritySchemes = []identityhttp.WireComponent{{Name: "APIKeyManagementBearer", Definition: []byte(`{"type":"http","scheme":"bearer","bearerFormat":"opaque native password session","description":"Exactly one Authorization Bearer credential; ambient cookies never supply authority."}`)}}
	}
	return out
}

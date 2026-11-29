package scimhttp

import (
	"strconv"

	identityhttp "github.com/faustbrian/go-identity/http"
	scim "github.com/faustbrian/go-scim"
)

func managedUsersSearchWire(limits scim.Limits, bodyMaximum int) *identityhttp.WireOperation {
	const searchURN = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
	projection := fields{"type": "array", "maxItems": limits.ResourceAttributes, "items": fields{"type": "string", "maxLength": limits.PathBytes}}
	request := wireObject([]string{"schemas"}, fields{
		"schemas":    schemaURN(searchURN),
		"filter":     fields{"type": "string", "maxLength": limits.FilterBytes},
		"sortBy":     fields{"type": "string", "maxLength": limits.PathBytes},
		"sortOrder":  fields{"type": "string", "enum": []string{"", "ascending", "descending"}},
		"startIndex": fields{"type": "integer", "description": "Native normalizes omitted or below-one values to 1."},
		"count":      fields{"type": "integer", "description": "Native uses its default when omitted, zero for negative counts, and caps the result at the effective page maximum."},
		"attributes": projection, "excludedAttributes": projection,
	})
	request["description"] = "Bounded native SearchRequest; send either inclusion or exclusion projection, not both. The JSON body is limited to " + strconv.Itoa(bodyMaximum) + " bytes."
	errorProperties := fields{
		"schemas": schemaURN(errorURN), "status": fields{"type": "string", "pattern": "^[45][0-9]{2}$"},
		"detail": fields{"type": "string"}, "scimType": fields{"type": "string"},
	}
	errorSchema := wireObject([]string{"schemas", "status", "detail"}, errorProperties)
	responses := fields{"200": wireResponse("Complete authorized User ListResponse from one native snapshot.", managedUsersListResponseSchema(limits))}
	for _, status := range []string{"400", "401", "403", "404", "405", "413", "415", "429", "500", "501", "503"} {
		responses[status] = wireResponse("Redacted SCIM Error; no partial page or credential.", errorSchema)
	}
	responses["413"] = wireResponse("Body exceeds a feature or outer stream limit.", wireObject([]string{"schemas", "status"}, errorProperties))
	for _, failure := range []struct{ status, code string }{
		{"400", "invalid_request"}, {"403", "https_required"}, {"421", "misdirected_request"}, {"503", "unavailable"},
	} {
		if _, exists := responses[failure.status]; !exists {
			responses[failure.status] = fields{"description": "Outer transport denial.", "content": fields{}}
		}
		responses[failure.status].(fields)["content"].(fields)["application/json"] = fields{"schema": wireObject([]string{"error"}, fields{"error": fields{"const": failure.code}})}
	}
	responses["403"].(fields)["content"].(fields)["text/plain"] = fields{"schema": fields{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["429"].(fields)["headers"] = fields{"Retry-After": fields{"schema": fields{"type": "integer", "minimum": 1, "maximum": 3600}}}
	return &identityhttp.WireOperation{
		SecuritySchemes: []identityhttp.WireComponent{{Name: "SCIMManagedUsersSearchBearer", Definition: []byte(`{"type":"http","scheme":"bearer","description":"Exactly one issued managed SCIM bearer, subject to current native connection, organization and operation authority."}`)}},
		Definition: wireJSON(fields{
			"operationId": managedUsersSearchOperation, "security": []fields{{"SCIMManagedUsersSearchBearer": []string{}}},
			"requestBody": fields{"required": true, "content": fields{scimMedia: fields{"schema": request}}}, "responses": responses,
			"description": "Exact HTTPS User Search POST. No query, cookies, conditionals, trailers or Idempotency-Key. Native authentication, authorization and SearchRequest planning precede one shared atomic rate.protocol charge for the configured client, full IP and tenant. The native owner applies the same filter, projection, sort and pagination as User List. Earlier deadlines win; no partial page, Group search, root search or GET selection.",
		}),
	}
}

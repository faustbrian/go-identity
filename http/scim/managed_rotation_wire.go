package scimhttp

import (
	"math"

	identityhttp "github.com/faustbrian/go-identity/http"
)

const managedRotationOperation = "identity.scim.connection-rotate"

func managedRotationWire(cookie string) *identityhttp.WireOperation {
	id := managedConnectionIDWire()
	mapping := wireObject([]string{"source", "target", "writable"}, fields{
		"source": fields{"enum": []string{"userName", "displayName"}},
		"target": fields{"type": "string", "minLength": 1, "maxLength": 128}, "writable": fields{"const": true},
	})
	record := wireObject([]string{"tenantID", "organizationID", "providerID", "connectionID", "mappings", "deprovisionPolicy", "version"}, fields{
		"tenantID": id, "organizationID": id, "connectionID": id,
		"providerID":        fields{"type": "string", "minLength": 1, "maxLength": 128, "pattern": `^[!-~]+$`, "not": fields{"pattern": `[/\\?#]`}},
		"mappings":          fields{"type": "array", "minItems": 1, "maxItems": 2, "items": mapping},
		"deprovisionPolicy": fields{"const": "remove-membership"},
		"version":           fields{"type": "integer", "minimum": 2, "maximum": uint64(math.MaxUint64)},
	})
	tokenID := managedConnectionIDWire()
	tokenID["readOnly"] = true
	tokenID["description"] = "Nonsecret exact successor token locator, paired with the original bearer disclosure only."
	success := wireObject([]string{"connection", "previousBearerDisposition"}, fields{
		"connection": record, "previousBearerDisposition": fields{"const": "revoked"},
		"bearer":  fields{"type": "string", "minLength": 32, "maxLength": 4096, "readOnly": true, "description": "Sensitive successor bearer. Present only in the invocation that confirms its own new commit."},
		"tokenID": tokenID,
	})
	success["dependentRequired"] = fields{"bearer": []string{"tokenID"}, "tokenID": []string{"bearer"}}
	errorSchema := wireObject([]string{"error"}, fields{"error": fields{
		"type": "string", "enum": []string{"invalid_request", "unauthenticated", "forbidden", "conflict", "rate_limited", "unavailable", "not_found", "method_not_allowed"},
	}})
	responses := fields{}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "429", "503"} {
		responses[status] = fields{"description": "No credential or committed result is confirmed to the caller.", "content": fields{"application/json": fields{"schema": errorSchema}}}
	}
	responses["200"] = fields{
		"description": "Original committed redacted successor and exact predecessor withdrawal. An exact retry does not reveal any credential.",
		"content":     fields{"application/json": fields{"schema": success}},
	}
	responses["429"].(fields)["headers"] = fields{"Retry-After": fields{"schema": fields{"type": "string", "pattern": "^[0-9]+$"}, "description": "Bounded ceiling seconds for a known shared rate limit."}}
	return &identityhttp.WireOperation{
		SecuritySchemes: []identityhttp.WireComponent{{Name: "SCIMManagedRotationCookie", Definition: wireJSON(fields{
			"type": "apiKey", "in": "cookie", "name": cookie, "description": "The original ordinary administrator session cookie.",
		})}},
		Definition: wireJSON(fields{
			"operationId": managedRotationOperation,
			"security":    []fields{{"SCIMManagedRotationCookie": []string{}}},
			"responses":   responses,
			"description": "Requires exact HTTPS Origin, the stored session synchronizer, native org:scim-write and shared secret rate admission. No Authorization header, Idempotency-Key or query custody. Repeat the identical connection and version after an uncertain response; recovery returns the original safe projection only and never generates another bearer.",
			"parameters": []fields{
				{"name": "Origin", "in": "header", "required": true, "schema": fields{"type": "string"}},
				{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": fields{"type": "string", "minLength": 43, "maxLength": 43, "writeOnly": true}},
			},
			"requestBody": fields{"required": true, "content": fields{"application/json": fields{"schema": wireObject([]string{"connectionID", "expectedVersion"}, fields{
				"connectionID": id, "expectedVersion": fields{"type": "integer", "minimum": 1, "maximum": uint64(math.MaxUint64 - 1)},
			})}}},
		}),
	}
}

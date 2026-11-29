package scimhttp

import (
	"math"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func managedMappingUpdateWire(cookie string) *identityhttp.WireOperation {
	id := managedConnectionIDWire()
	provider := fields{"type": "string", "minLength": 1, "maxLength": 128, "pattern": `^[!-~]+$`, "not": fields{"pattern": `[/\\?#]`}}
	policy := fields{"const": "remove-membership"}
	predecessor := fields{"type": "integer", "minimum": 1, "maximum": uint64(math.MaxUint64 - 1)}
	successor := fields{"type": "integer", "minimum": 2, "maximum": uint64(math.MaxUint64)}
	mapping := wireObject([]string{"source", "target", "writable"}, fields{
		"source": fields{"enum": []string{"userName", "displayName"}},
		"target": fields{"type": "string", "minLength": 1, "maxLength": 128}, "writable": fields{"const": true},
	})
	mappings := fields{"type": "array", "minItems": 1, "maxItems": 2, "items": mapping,
		"contains":    fields{"required": []string{"source"}, "properties": fields{"source": fields{"const": "userName"}}},
		"minContains": 1, "maxContains": 1}
	request := wireObject([]string{"organizationID", "providerID", "connectionID", "expectedVersion", "mappings", "deprovisionPolicy"}, fields{
		"organizationID": id, "providerID": provider, "connectionID": id, "expectedVersion": predecessor, "mappings": mappings, "deprovisionPolicy": policy,
	})
	record := wireObject([]string{"tenantID", "organizationID", "providerID", "connectionID", "mappings", "deprovisionPolicy", "version"}, fields{
		"tenantID": id, "organizationID": id, "providerID": provider, "connectionID": id, "mappings": mappings, "deprovisionPolicy": policy, "version": successor,
	})
	errorSchema := wireObject([]string{"error"}, fields{"error": fields{
		"type": "string", "enum": []string{"invalid_request", "unauthenticated", "forbidden", "conflict", "rate_limited", "unavailable", "not_found", "method_not_allowed"},
	}})
	responses := fields{}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "429", "503"} {
		responses[status] = fields{"description": "No mapping result or credential was confirmed to the caller.", "content": fields{"application/json": fields{"schema": errorSchema}}}
	}
	responses["200"] = fields{
		"description": "The original committed mapping successor, including exact native replay. No bearer is revealed or changed.",
		"content":     fields{"application/json": fields{"schema": wireObject([]string{"connection"}, fields{"connection": record})}},
	}
	responses["429"].(fields)["headers"] = fields{"Retry-After": fields{"schema": fields{"type": "string", "pattern": "^[0-9]+$"}, "description": "Bounded ceiling seconds for a known audited limit."}}
	return &identityhttp.WireOperation{
		SecuritySchemes: []identityhttp.WireComponent{{Name: "SCIMManagedMappingUpdateCookie", Definition: wireJSON(fields{
			"type": "apiKey", "in": "cookie", "name": cookie, "description": "The original ordinary administrator session cookie.",
		})}},
		Definition: wireJSON(fields{
			"operationId": managedMappingUpdateOperation,
			"security":    []fields{{"SCIMManagedMappingUpdateCookie": []string{}}},
			"responses":   responses,
			"description": "Requires exact HTTPS Origin, the stored session synchronizer, and native fresh org:scim-write. Retries must reuse the original Idempotency-Key and intent. Only the selected profile and version change; provisioning credentials and existing directory records are not replaced.",
			"parameters": []fields{
				{"name": "Origin", "in": "header", "required": true, "schema": fields{"type": "string"}},
				{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": fields{"type": "string", "minLength": 43, "maxLength": 43, "writeOnly": true}},
				{"name": "Idempotency-Key", "in": "header", "required": true, "schema": fields{"type": "string", "minLength": 1, "maxLength": 256, "writeOnly": true}},
			},
			"requestBody": fields{"required": true, "content": fields{"application/json": fields{"schema": request}}},
		}),
	}
}

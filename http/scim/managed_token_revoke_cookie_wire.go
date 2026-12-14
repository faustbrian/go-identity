package scimhttp

import (
	"math"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func managedTokenRevokeCookieWire(cookie string) *identityhttp.WireOperation {
	errorSchema := wireObject([]string{"error"}, fields{"error": fields{
		"type": "string", "enum": []string{"invalid_request", "unauthenticated", "forbidden", "conflict", "rate_limited", "unavailable", "not_found", "method_not_allowed"},
	}})
	responses := fields{}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "429", "503"} {
		responses[status] = fields{"description": "Request not confirmed; no credential or command is disclosed.", "content": fields{"application/json": fields{"schema": errorSchema}}}
	}
	responses["200"] = fields{
		"description": "The original exact token withdrawal was confirmed, including exact replay.",
		"content":     fields{"application/json": fields{"schema": wireObject([]string{"propagation"}, fields{"propagation": fields{"const": "revoked"}})}},
	}
	responses["429"].(fields)["headers"] = fields{"Retry-After": fields{"schema": fields{"type": "string", "pattern": "^[0-9]+$"}, "description": "Bounded ceiling seconds for a known audited limit."}}
	return &identityhttp.WireOperation{
		SecuritySchemes: []identityhttp.WireComponent{{Name: "SCIMManagedTokenRevokeCookie", Definition: wireJSON(fields{
			"type": "apiKey", "in": "cookie", "name": cookie, "description": "The original ordinary administrator session cookie.",
		})}},
		Definition: wireJSON(fields{
			"operationId": managedTokenRevokeOperation,
			"security":    []fields{{"SCIMManagedTokenRevokeCookie": []string{}}},
			"responses":   responses,
			"description": "Requires exact HTTPS Origin, the stored session synchronizer, native fresh org:scim-credentials and one shared rate.admin admission on every attempt. No Authorization header, Idempotency-Key or query custody. Repeat identical connection, token and version after an uncertain response; successful recovery confirms only the original command. It never replaces the token or deletes the connection.",
			"parameters": []fields{
				{"name": "Origin", "in": "header", "required": true, "schema": fields{"type": "string"}},
				{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": fields{"type": "string", "minLength": 43, "maxLength": 43, "writeOnly": true}},
			},
			"requestBody": fields{"required": true, "content": fields{"application/json": fields{"schema": wireObject([]string{"connectionID", "expectedVersion", "tokenID"}, fields{
				"connectionID": managedConnectionIDWire(), "tokenID": managedConnectionIDWire(),
				"expectedVersion": fields{"type": "integer", "minimum": 1, "maximum": uint64(math.MaxUint64 - 1)},
			})}}},
		}),
	}
}

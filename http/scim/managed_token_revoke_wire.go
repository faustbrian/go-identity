package scimhttp

import (
	"math"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func managedTokenRevokeWire() *identityhttp.WireOperation {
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
		SecuritySchemes: []identityhttp.WireComponent{{Name: "SCIMManagedTokenRevokeBearer", Definition: []byte(`{"type":"http","scheme":"bearer","bearerFormat":"opaque native session","description":"Exactly one explicit fresh administrator session bearer; cookies and provisioning bearers grant no authority."}`)}},
		Definition: wireJSON(fields{
			"operationId": managedTokenRevokeOperation,
			"security":    []fields{{"SCIMManagedTokenRevokeBearer": []string{}}},
			"responses":   responses,
			"description": "Requires native fresh org:scim-credentials and charges shared rate.admin on every attempt. No Idempotency-Key, query fields or cookie authority. Repeat the identical target fields after an uncertain response; a successful retry confirms only the original command. It does not replace the token or delete the connection.",
			"requestBody": fields{"required": true, "content": fields{"application/json": fields{"schema": wireObject([]string{"connectionID", "expectedVersion", "tokenID"}, fields{
				"connectionID": managedConnectionIDWire(), "tokenID": managedConnectionIDWire(),
				"expectedVersion": fields{"type": "integer", "minimum": 1, "maximum": uint64(math.MaxUint64 - 1)},
			})}}},
		}),
	}
}

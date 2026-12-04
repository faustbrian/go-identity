package scimhttp

import (
	"encoding/json"
	"strconv"

	identityhttp "github.com/faustbrian/go-identity/http"
	scim "github.com/faustbrian/go-scim"
)

type fields = map[string]any

const (
	bulkRequestURN  = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
	bulkResponseURN = "urn:ietf:params:scim:api:messages:2.0:BulkResponse"
	discoveryURN    = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	errorURN        = "urn:ietf:params:scim:api:messages:2.0:Error"
)

func scimOperationWire(operation string, policy scim.BulkPolicy, effectiveDiscovery fields) *identityhttp.WireOperation {
	definition, wire := scimOperationWireParts(operation, policy, effectiveDiscovery)
	wire.Definition = wireJSON(definition)
	return wire
}

func scimOperationWireParts(operation string, policy scim.BulkPolicy, effectiveDiscovery fields) (fields, *identityhttp.WireOperation) {
	responses := fields{}
	for status, description := range map[int]string{
		400: "Invalid request.", 401: "A SCIM bearer credential is required.",
		403: "The authenticated client or resource tenant is not authorized.",
		429: "The shared protocol quota is exhausted.", 503: "Authority or the outcome is unavailable.",
	} {
		responses[strconv.Itoa(status)] = wireResponse(description, fields{"$ref": "#/components/schemas/SCIMError"})
	}
	responses["429"].(fields)["headers"] = fields{"Retry-After": fields{
		"description": "Seconds until the longest exhausted bucket permits a retry.",
		"schema":      fields{"type": "integer", "minimum": 1, "maximum": 3600},
	}}
	op := fields{
		"operationId": operation, "security": []fields{{"SCIMBearer": []string{}}}, "responses": responses,
	}
	wire := &identityhttp.WireOperation{}
	if operation == bulkOperation {
		op["summary"] = "Execute a complete bounded SCIM Bulk request"
		op["description"] = "Processed children are returned in request order. The executor retains the original authorized result on replay and does not issue a partial response for unresolved work."
		op["parameters"] = []fields{{"name": "Idempotency-Key", "in": "header", "required": false,
			"schema": fields{"type": "string", "minLength": 1, "maxLength": 256}}}
		op["requestBody"] = fields{"required": true, "content": fields{scimMedia: fields{"schema": bulkRequestSchema(policy)}}}
		responses["200"] = wireResponse("Complete BulkResponse.", bulkResponseSchema(policy))
		for status, description := range map[string]string{
			"409": "The optional key conflicts with the canonical request.",
			"413": "The request or preflight response exceeds an effective limit.",
			"415": "SCIM JSON with identity content encoding is required.",
			"501": "The requested profile is not supported by this executor.",
		} {
			responses[status] = wireResponse(description, fields{"$ref": "#/components/schemas/SCIMError"})
		}
		wire.SecuritySchemes = []identityhttp.WireComponent{{Name: "SCIMBearer", Definition: wireJSON(fields{"type": "http", "scheme": "bearer"})}}
		wire.Schemas = []identityhttp.WireComponent{{Name: "SCIMError", Definition: wireJSON(wireObject([]string{"schemas", "status", "detail"}, fields{
			"schemas": schemaURN(errorURN), "status": fields{"type": "string", "pattern": "^[45][0-9]{2}$"},
			"scimType": fields{"type": "string"}, "detail": fields{"type": "string"},
		}))}}
	} else {
		op["summary"] = "Read SCIM capabilities for the selected Bulk executor"
		if effectiveDiscovery == nil {
			effectiveDiscovery = discoverySchema(policy)
		}
		responses["200"] = wireResponse("Authorized effective ServiceProviderConfig.", effectiveDiscovery)
		responses["415"] = wireResponse("A discovery request cannot carry content encoding.", fields{"$ref": "#/components/schemas/SCIMError"})
	}
	return op, wire
}

func managedGroupBulkWire(policy scim.BulkPolicy) *identityhttp.WireOperation {
	definition, wire := scimOperationWireParts(bulkOperation, policy, nil)
	definition["summary"] = "Execute native managed Group-only Bulk"
	definition["description"] = "Exact canonical HTTPS tenant POST with one issued managed bearer and an optional original Idempotency-Key. Group-only POST, PUT, PATCH and DELETE use the native bounded graph and durable replay; User and mixed Bulk are not supported. Current native bearer and connection authority precede one shared atomic protocol admission, including on replay. Raw and decoded input fit the advertised native payload limit. Complete bounded BulkResponse bytes are forwarded unchanged; uncertain work never produces a partial response. No cookie authority, alternate credential, query, conditional headers, trailers or transport retry is selected."
	request := bulkRequestSchema(policy)
	operations := request["properties"].(fields)["Operations"].(fields)
	child := operations["items"].(fields)
	properties := child["properties"].(fields)
	properties["method"] = fields{"type": "string", "enum": []string{"POST", "PUT", "PATCH", "DELETE"}}
	properties["path"] = fields{"type": "string", "pattern": `^/Groups(?:/[^/?#]+)?$`,
		"description": "Native canonical Group collection/create or Group resource target, including bounded request-local bulkId references. Native validation binds method, target, version and writable data."}
	definition["requestBody"] = fields{"required": true, "content": fields{scimMedia: fields{"schema": request}}}
	wire.Definition = wireJSON(definition)
	return wire
}

func managedGroupAndUserDeleteBulkWire(policy scim.BulkPolicy) *identityhttp.WireOperation {
	definition, wire := scimOperationWireParts(bulkOperation, policy, nil)
	definition["summary"] = "Execute native managed Group and acyclic User DELETE Bulk"
	definition["description"] = "Exact canonical HTTPS tenant POST with one issued managed bearer and an optional original Idempotency-Key. This selects ExecuteManagedGroupAndUserDeleteBulkProtocol for Group POST, PUT, PATCH and DELETE plus acyclic User DELETE. User POST, PUT and PATCH are not supported; no generic mixed-resource or cyclic User profile is selected. Native parsing, resource limits, bounded graph execution and durable replay remain native-owned. Current native bearer and connection authority precede one shared atomic protocol admission, including on replay. Raw and decoded input fit the configured native payload limit. Complete bounded BulkResponse bytes are forwarded unchanged; uncertain work never produces a partial response. No cookie authority, alternate credential, query, conditional headers, trailers or transport retry is selected."
	request := bulkRequestSchema(policy)
	operations := request["properties"].(fields)["Operations"].(fields)
	group := managedBulkChildSchema([]string{"POST", "PUT", "PATCH", "DELETE"}, `^/Groups(?:/[^/?#]+)?$`)
	userDelete := managedBulkChildSchema([]string{"DELETE"}, `^/Users/[^/?#]+$`)
	delete(userDelete["properties"].(fields), "data")
	operations["items"] = fields{"oneOf": []fields{group, userDelete},
		"description": "Native validation binds each method, canonical target, version and writable data, and enforces graph and resource limits. User operations are limited to acyclic DELETE."}
	definition["requestBody"] = fields{"required": true, "content": fields{scimMedia: fields{"schema": request}}}
	wire.Definition = wireJSON(definition)
	return wire
}

func managedBulkWire(policy scim.BulkPolicy, userCreate, userDelete bool) *identityhttp.WireOperation {
	definition, wire := scimOperationWireParts(bulkOperation, policy, nil)
	definition["summary"] = "Execute native managed Group Bulk with selected acyclic User operations"
	definition["description"] = "Exact canonical HTTPS tenant POST with one issued managed bearer and an optional original Idempotency-Key. This selects ExecuteManagedBulkProtocol. Group POST, PUT, PATCH and DELETE are always enabled. The trusted immutable native and wire selections must agree: UserCreate=" + strconv.FormatBool(userCreate) + ", UserDelete=" + strconv.FormatBool(userDelete) + ". UserCreate selects acyclic User POST only at /Users with its own data and unique request-local bulkId, without a version. UserDelete independently selects acyclic User DELETE. User PUT, PATCH and cycles are unsupported. Native parsing, resource limits, bounded graph execution and durable replay remain native-owned. Current native bearer and connection authority precede one shared atomic protocol admission, including on replay. Raw and decoded input fit the configured native payload limit. Complete bounded BulkResponse bytes are forwarded unchanged; uncertain work never produces a partial response. No cookie authority, alternate credential, query, conditional headers, trailers or transport retry is selected."
	request := bulkRequestSchema(policy)
	operations := request["properties"].(fields)["Operations"].(fields)
	operations["items"] = fields{"oneOf": managedBulkChildVariants(userCreate, userDelete),
		"description": "Native validation binds each selected method, canonical target, version and writable data, and enforces graph and resource limits. Selected User operations are acyclic only."}
	definition["requestBody"] = fields{"required": true, "content": fields{scimMedia: fields{"schema": request}}}
	wire.Definition = wireJSON(definition)
	return wire
}

func managedBulkWithUserReplaceWire(policy scim.BulkPolicy, userCreate, userDelete bool) *identityhttp.WireOperation {
	definition, wire := scimOperationWireParts(bulkOperation, policy, nil)
	definition["summary"] = "Execute native managed Group Bulk with acyclic User replacement and selected User operations"
	definition["description"] = "Exact canonical HTTPS tenant POST with one issued managed bearer and an optional original Idempotency-Key. This selects ExecuteManagedBulkProtocol with acyclic User PUT at /Users/{id}, complete writable User data and a required strong original child version. Group POST, PUT, PATCH and DELETE are always enabled. The trusted immutable native and wire selections must agree: UserCreate=" + strconv.FormatBool(userCreate) + ", UserDelete=" + strconv.FormatBool(userDelete) + ". UserCreate independently selects acyclic User POST only at /Users with its own data and unique request-local bulkId, without a version. UserDelete independently selects acyclic User DELETE. User PATCH and cycles are unsupported. Native parsing, resource limits, bounded graph execution and durable replay remain native-owned. Current native bearer and connection authority precede one shared atomic protocol admission, including on replay. Raw and decoded input fit the configured native payload limit. Complete bounded BulkResponse bytes are forwarded unchanged; uncertain work never produces a partial response. No cookie authority, alternate credential, query, conditional headers, trailers or transport retry is selected."
	request := bulkRequestSchema(policy)
	operations := request["properties"].(fields)["Operations"].(fields)
	replacement := wireObject([]string{"method", "path", "version", "data"}, fields{
		"method": fields{"const": "PUT"},
		// go-scim schema.go safeID caps the segment at 128 bytes after /Users/.
		"path": fields{"type": "string", "pattern": `^/Users/[^/\\?#\x00-\x20\x7f]+$`, "maxLength": 135,
			"not": fields{"enum": []string{"/Users/.", "/Users/.."}}},
		// Match go-scim schema.go validVersion's strong original Version grammar.
		"version": fields{"type": "string", "minLength": 3, "maxLength": 256, "pattern": `^"[\x21\x23-\x5b\x5d-\x7e]+"$`},
		"bulkId":  fields{"type": "string"},
		"data": fields{"type": "object", "required": []string{"schemas", "userName"}, "properties": fields{
			"schemas":  fields{"type": "array", "minItems": 1, "items": fields{"type": "string"}},
			"userName": fields{"type": "string", "minLength": 1},
		}, "additionalProperties": true,
			"description": "Complete writable User and declared extensions; the native schema owns mutability, resource limits and omission of optional writable attributes."},
	})
	variants := append(managedBulkChildVariants(userCreate, userDelete), replacement)
	operations["items"] = fields{"oneOf": variants,
		"description": "Native validation binds each selected method, canonical target, original version and complete writable data, and enforces graph and resource limits. Selected User operations are acyclic only."}
	definition["requestBody"] = fields{"required": true, "content": fields{scimMedia: fields{"schema": request}}}
	wire.Definition = wireJSON(definition)
	return wire
}

func managedBulkChildVariants(userCreate, userDelete bool) []fields {
	variants := []fields{managedBulkChildSchema([]string{"POST", "PUT", "PATCH", "DELETE"}, `^/Groups(?:/[^/?#]+)?$`)}
	if userCreate {
		variants = append(variants, wireObject([]string{"method", "path", "bulkId", "data"}, fields{
			"method": fields{"const": "POST"}, "path": fields{"const": "/Users"},
			"bulkId": fields{"type": "string", "minLength": 1}, "data": fields{"type": "object"},
		}))
	}
	if userDelete {
		child := managedBulkChildSchema([]string{"DELETE"}, `^/Users/[^/?#]+$`)
		delete(child["properties"].(fields), "data")
		variants = append(variants, child)
	}
	return variants
}

func managedBulkChildSchema(methods []string, pathPattern string) fields {
	return wireObject([]string{"method", "path"}, fields{
		"method": fields{"type": "string", "enum": methods},
		"path":   fields{"type": "string", "pattern": pathPattern},
		"bulkId": fields{"type": "string"}, "version": fields{"type": "string"}, "data": fields{"type": "object"},
	})
}

func bulkRequestSchema(policy scim.BulkPolicy) fields {
	child := wireObject([]string{"method", "path"}, fields{
		"method": fields{"type": "string"}, "path": fields{"type": "string"}, "bulkId": fields{"type": "string"},
		"version": fields{"type": "string"}, "data": fields{"type": "object"},
	})
	return wireObject([]string{"schemas", "Operations"}, fields{
		"schemas": schemaURN(bulkRequestURN), "failOnErrors": fields{"type": "integer", "minimum": 0, "maximum": 100},
		"Operations": fields{"type": "array", "minItems": 1, "maxItems": policy.MaxOperations, "items": child},
	})
}

func bulkResponseSchema(policy scim.BulkPolicy) fields {
	child := wireObject([]string{"method", "status"}, fields{
		"method": fields{"type": "string"}, "bulkId": fields{"type": "string"},
		"status": fields{"type": "string", "pattern": "^[245][0-9]{2}$"}, "location": fields{"type": "string"},
		"version": fields{"type": "string"}, "response": fields{"$ref": "#/components/schemas/SCIMError"},
	})
	return wireObject([]string{"schemas", "Operations"}, fields{
		"schemas":    schemaURN(bulkResponseURN),
		"Operations": fields{"type": "array", "maxItems": policy.MaxOperations, "items": child},
	})
}

func discoverySchema(policy scim.BulkPolicy) fields {
	flag := func(supported bool) fields {
		return wireObject([]string{"supported"}, fields{"supported": fields{"const": supported}})
	}
	return wireObject(
		[]string{"schemas", "bulk", "patch", "filter", "changePassword", "sort", "etag", "authenticationSchemes"},
		fields{
			"schemas": schemaURN(discoveryURN), "documentationUri": fields{"type": "string"},
			"bulk": wireObject([]string{"supported", "maxOperations", "maxPayloadSize"}, fields{
				"supported": fields{"const": true}, "maxOperations": fields{"const": policy.MaxOperations},
				"maxPayloadSize": fields{"const": policy.MaxPayloadBytes},
			}),
			"patch": flag(true), "sort": flag(true), "etag": flag(true), "changePassword": flag(false),
			"filter": wireObject([]string{"supported", "maxResults"}, fields{
				"supported": fields{"const": true}, "maxResults": fields{"type": "integer", "minimum": 1, "maximum": 1000},
			}),
			"authenticationSchemes": fields{"type": "array", "minItems": 1, "maxItems": 1, "items": fields{"type": "object"}},
		},
	)
}

func wireObject(required []string, properties fields) fields {
	return fields{"type": "object", "required": required, "properties": properties, "additionalProperties": false}
}

func schemaURN(urn string) fields {
	return fields{"type": "array", "minItems": 1, "maxItems": 1, "items": fields{"const": urn}}
}

func wireResponse(description string, schema fields) fields {
	return fields{"description": description, "content": fields{scimMedia: fields{"schema": schema}}}
}

// Values built above are finite literals and bounded policy integers.
func wireJSON(v fields) []byte {
	encoded, _ := json.Marshal(v)
	return encoded
}

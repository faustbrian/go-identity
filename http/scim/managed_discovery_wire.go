package scimhttp

import (
	identityhttp "github.com/faustbrian/go-identity/http"
	scim "github.com/faustbrian/go-scim"
)

func managedDiscoveryWire(route discoveryRoute, limits scim.Limits, maximumURL int) *identityhttp.WireOperation {
	parameters := []fields{}
	if route.parameter != "" {
		// NewRouter also applies its hard raw path ceiling before dispatch.
		maximum := min(limits.StringBytes, min(maximumURL, 2048)-len(route.path)-1)
		parameter := fields{"type": "string", "minLength": 1, "maxLength": maximum}
		if route.parameter == "schema_uri" {
			parameter["pattern"] = `^urn:[A-Za-z0-9-]+:[A-Za-z0-9._~:@&=+$-]+$`
		} else {
			parameter["maxLength"] = min(maximum, 128)
			parameter["pattern"] = `^[A-Za-z0-9._~-]+$`
			parameter["not"] = fields{"enum": []string{".", "..", ".search"}}
		}
		parameters = append(parameters, fields{"name": route.parameter, "in": "path", "required": true, "schema": parameter,
			"description": "One literal canonical path segment; no escaped aliases, normalization or nested paths."})
	}
	document := managedDiscoveryDocumentSchema(route.schemaURN, limits)
	if route.parameter == "" {
		count := fields{"type": "integer", "minimum": 0, "maximum": limits.ResourceAttributes}
		document = wireObject([]string{"schemas", "totalResults", "Resources", "startIndex", "itemsPerPage"}, fields{
			"schemas": schemaURN(managedUsersListResponseURN), "totalResults": count, "startIndex": fields{"const": 1}, "itemsPerPage": count,
			"Resources": fields{"type": "array", "maxItems": limits.ResourceAttributes, "items": document},
		})
	}
	return managedDiscoveryWireDefinition(route, parameters, document, "Complete authorized native catalog value.",
		"Exact canonical HTTPS catalog GET. No body, query, content headers, cookies, conditionals, trailers or Idempotency-Key. Both native resource policies precede one shared atomic protocol admission. Bounded native catalog output is forwarded unchanged; an admitted unknown item returns SCIM not found. No resources, writes, Bulk or ServiceProviderConfig are enabled by this selection.")
}

func managedDiscoveryWireDefinition(route discoveryRoute, parameters []fields, document fields, success, description string) *identityhttp.WireOperation {
	protocolError := wireObject([]string{"schemas", "status", "detail"}, fields{
		"schemas": schemaURN(errorURN), "status": fields{"type": "string", "pattern": "^[45][0-9]{2}$"},
		"detail": fields{"type": "string"}, "scimType": fields{"type": "string"},
	})
	responses := fields{"200": wireResponse(success, document)}
	for _, status := range []string{"400", "401", "403", "404", "405", "415", "429", "500", "501", "503"} {
		responses[status] = wireResponse("Redacted SCIM Error; no partial catalog or credential.", protocolError)
	}
	routerError := wireObject([]string{"error"}, fields{"error": fields{"type": "string", "minLength": 1, "maxLength": 64}})
	for _, status := range []string{"400", "403", "404", "405", "503"} {
		responses[status].(fields)["content"].(fields)["application/json"] = fields{"schema": routerError}
	}
	responses["403"].(fields)["content"].(fields)["text/plain"] = fields{"schema": fields{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["421"] = fields{"description": "Request host is not selected for this router.", "content": fields{"application/json": fields{"schema": routerError}}}
	responses["401"].(fields)["headers"] = fields{"WWW-Authenticate": fields{"schema": fields{"const": "Bearer"}}}
	responses["429"].(fields)["headers"] = fields{"Retry-After": fields{"schema": fields{"type": "integer", "minimum": 1, "maximum": 3600}}}
	return &identityhttp.WireOperation{
		SecuritySchemes: []identityhttp.WireComponent{{Name: route.scheme, Definition: []byte(`{"type":"http","scheme":"bearer","description":"Exactly one issued managed SCIM bearer; the native owner checks current authority for both resource types."}`)}},
		Definition: wireJSON(fields{
			"operationId": route.id, "parameters": parameters, "responses": responses, "security": []fields{{route.scheme: []string{}}},
			"description": description,
		}),
	}
}

func managedDiscoveryDocumentSchema(urn string, limits scim.Limits) fields {
	name := fields{"type": "string", "minLength": 1, "maxLength": limits.StringBytes}
	properties := fields{"schemas": schemaURN(urn), "id": name, "name": name,
		"description": fields{"type": "string", "maxLength": limits.StringBytes}}
	if urn == discoverySchemaURN {
		properties["attributes"] = fields{"type": "array", "maxItems": limits.ResourceAttributes, "items": managedDiscoveryAttributeSchema(limits, limits.ResourceDepth)}
		return wireObject([]string{"schemas", "id", "name", "attributes"}, properties)
	}
	properties["endpoint"] = name
	properties["schema"] = name
	properties["schemaExtensions"] = fields{"type": "array", "maxItems": limits.ResourceAttributes,
		"items": wireObject([]string{"schema", "required"}, fields{"schema": name, "required": fields{"type": "boolean"}})}
	return wireObject([]string{"schemas", "id", "name", "endpoint", "schema", "schemaExtensions"}, properties)
}

func managedDiscoveryAttributeSchema(limits scim.Limits, depth int) fields {
	name := fields{"type": "string", "minLength": 1, "maxLength": limits.StringBytes}
	flag := fields{"type": "boolean"}
	properties := fields{
		"name": name, "type": fields{"enum": []string{"string", "boolean", "integer", "decimal", "dateTime", "reference", "complex", "binary"}},
		"multiValued": flag, "required": flag, "caseExact": flag,
		"mutability":      fields{"enum": []string{"readOnly", "readWrite", "immutable", "writeOnly"}},
		"returned":        fields{"enum": []string{"always", "never", "default", "request"}},
		"uniqueness":      fields{"enum": []string{"none", "server"}},
		"referenceTypes":  fields{"type": "array", "maxItems": limits.ResourceAttributes, "items": name},
		"canonicalValues": fields{"type": "array", "maxItems": limits.ResourceAttributes, "items": name},
	}
	if depth > 1 {
		properties["subAttributes"] = fields{"type": "array", "maxItems": limits.ResourceAttributes, "items": managedDiscoveryAttributeSchema(limits, depth-1)}
	}
	return wireObject([]string{"name", "type", "multiValued", "required", "caseExact", "mutability", "returned", "uniqueness"}, properties)
}

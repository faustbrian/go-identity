package scimhttp

import (
	"strconv"

	identityhttp "github.com/faustbrian/go-identity/http"
	scim "github.com/faustbrian/go-scim"
)

func managedBulkWithUserMutationsWire(policy scim.BulkPolicy, userCreate, userDelete bool, users ManagedBulkUserMutations) *identityhttp.WireOperation {
	definition, wire := scimOperationWireParts(bulkOperation, policy, nil)
	definition["summary"] = "Execute native managed Group Bulk with selected acyclic User mutations"
	definition["description"] = "Exact canonical HTTPS tenant POST with one issued managed bearer and an optional original Idempotency-Key. The opaque ExecuteManagedBulkProtocol port must bind the matching native ExecuteManagedBulkWithUserMutationsProtocol selection. Group POST, PUT, PATCH and DELETE are always enabled. The trusted immutable native and wire selections must agree: UserCreate=" + strconv.FormatBool(userCreate) + ", UserDelete=" + strconv.FormatBool(userDelete) + ", UserReplace=" + strconv.FormatBool(users.Replace) + ", UserPatch=" + strconv.FormatBool(users.Patch) + ". User POST and DELETE remain independently selected; PUT requires complete writable User data, while PATCH requires actual ordered PatchOp data. Selected User mutations require a canonical /Users/{id} resource and a strong original child version. User cycles are unsupported. Native parsing, limits, current issued-bearer and connection authority, original child Work, source withdrawal, committed-successor recovery and durable replay remain native-owned without renewing original evidence. Current native authority precedes one shared atomic protocol admission, including on replay. Complete bounded BulkResponse bytes are forwarded unchanged; uncertain work never produces a partial response. No standalone route, discovery, cookie authority, alternate credential, query, conditional headers, trailers or transport retry is selected."
	request := bulkRequestSchema(policy)
	variants := managedBulkChildVariants(userCreate, userDelete)
	if users.Replace {
		variants = append(variants, managedBulkUserReplaceChildSchema())
	}
	if users.Patch {
		variants = append(variants, managedBulkUserConditionalChildSchema("PATCH", managedBulkUserPatchDataSchema()))
	}
	operations := request["properties"].(fields)["Operations"].(fields)
	operations["items"] = fields{"oneOf": variants,
		"description": "Native validation binds each selected method, canonical target, strong original version and complete method-specific data. Selected User operations are acyclic only; field policies, extensions, operation limits and effects remain native-owned."}
	definition["requestBody"] = fields{"required": true, "content": fields{scimMedia: fields{"schema": request}}}
	wire.Definition = wireJSON(definition)
	return wire
}

func managedBulkUserReplaceChildSchema() fields {
	return managedBulkUserConditionalChildSchema("PUT", fields{
		"type": "object", "required": []string{"schemas", "userName"}, "properties": fields{
			"schemas":  fields{"type": "array", "minItems": 1, "items": fields{"type": "string"}},
			"userName": fields{"type": "string", "minLength": 1},
		}, "additionalProperties": true,
		"description": "Complete writable User and declared extensions; the native schema owns mutability, resource limits and omission of optional writable attributes.",
	})
}

func managedBulkUserConditionalChildSchema(method string, data fields) fields {
	return wireObject([]string{"method", "path", "version", "data"}, fields{
		"method": fields{"const": method},
		// go-scim schema.go safeID caps the segment at 128 bytes after /Users/.
		"path": fields{"type": "string", "pattern": `^/Users/[^/\\?#\x00-\x20\x7f]+$`, "maxLength": 135,
			"not": fields{"enum": []string{"/Users/.", "/Users/.."}}},
		// Match go-scim schema.go validVersion's strong original Version grammar.
		"version": fields{"type": "string", "minLength": 3, "maxLength": 256, "pattern": `^"[\x21\x23-\x5b\x5d-\x7e]+"$`},
		"bulkId":  fields{"type": "string"}, "data": data,
	})
}

func managedBulkUserPatchDataSchema() fields {
	path := fields{"type": "string", "minLength": 1}
	// go-scim parsePatchDocument distinguishes remove (path, no value), a
	// path-targeted add/replace (value), and a pathless object assignment.
	// Native policy owns attribute/path validity and configured resource bounds.
	operations := []fields{
		wireObject([]string{"op", "path", "value"}, fields{
			"op": fields{"enum": []string{"add", "replace"}}, "path": path, "value": fields{},
		}),
		wireObject([]string{"op", "value"}, fields{
			"op":    fields{"enum": []string{"add", "replace"}},
			"value": fields{"type": "object", "minProperties": 1, "additionalProperties": true},
		}),
		wireObject([]string{"op", "path"}, fields{
			"op": fields{"const": "remove"}, "path": path,
		}),
	}
	return wireObject([]string{"schemas", "Operations"}, fields{
		"schemas":    schemaURN("urn:ietf:params:scim:api:messages:2.0:PatchOp"),
		"Operations": fields{"type": "array", "minItems": 1, "items": fields{"oneOf": operations}},
	})
}

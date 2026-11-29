package scimhttp

import (
	identityhttp "github.com/faustbrian/go-identity/http"
	scim "github.com/faustbrian/go-scim"
)

func managedRootSearchWire(limits scim.Limits, bodyMaximum, maximumMembers int) *identityhttp.WireOperation {
	const userCore = "urn:ietf:params:scim:schemas:core:2.0:User"
	const groupCore = "urn:ietf:params:scim:schemas:core:2.0:Group"
	resource := fields{"oneOf": []fields{
		managedRootResourceSchema(managedUsersProjectionSchema(limits), userCore, groupCore),
		managedRootResourceSchema(managedGroupsProjectionSchema(limits, maximumMembers), groupCore, userCore),
	}}
	return managedSearchWire(limits, bodyMaximum, managedSearchWireProfile{
		operation: managedRootSearchOperation, bearer: "SCIMManagedRootSearchBearer",
		successDescription: "Complete authorized mixed User and Group ListResponse from one native snapshot.",
		successSchema:      managedSearchListResponseSchema(limits, resource),
		description:        "Exact mixed HTTPS Search POST. No query, cookies, conditionals, trailers or Idempotency-Key. The native owner verifies the managed bearer and both User and Group policies before one shared atomic rate.protocol charge and one bounded mixed snapshot. Filtering, projection, sorting, pagination and the explicit Group member limit remain native-owned. Earlier deadlines win. No partial page, sibling search or GET selection.",
	})
}

func managedRootResourceSchema(projection fields, core, otherCore string) fields {
	// The shared projection shape allows declared extensions. Distinguish the
	// resource by its always-returned core schema so a Group cannot validate as
	// a User and thereby bypass its independently configured member limit.
	return fields{"allOf": []fields{projection, {"properties": fields{
		"schemas": fields{"contains": fields{"const": core}, "not": fields{"contains": fields{"const": otherCore}}},
	}}}}
}

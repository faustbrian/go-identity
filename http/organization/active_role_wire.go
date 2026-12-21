package organizationhttp

func activeRoleResponseSchema(dynamicRole any) any {
	object := func(required []string, fields map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	version := func(min uint64) any { return map[string]any{"type": "integer", "minimum": min, "maximum": ^uint64(0)} }
	id := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	static := object([]string{"role", "policyID", "policyVersion"}, map[string]any{
		"role":     map[string]any{"type": "string", "enum": []string{"owner", "administrator", "member"}},
		"policyID": id, "policyVersion": version(1),
	})
	role := object([]string{"organizationID", "staticRole", "dynamicRoles", "organizationVersion", "memberVersion", "memberAuthorizationVersion", "dynamicPolicyVersion", "teamBindingsVersion"}, map[string]any{
		"organizationID": id, "staticRole": static,
		"dynamicRoles":        map[string]any{"type": "array", "maxItems": 31, "items": dynamicRole},
		"organizationVersion": version(1), "memberVersion": version(1), "memberAuthorizationVersion": version(1),
		"dynamicPolicyVersion": version(0), "teamBindingsVersion": map[string]any{"type": "integer", "minimum": 0, "maximum": 1},
	})
	return map[string]any{"oneOf": []any{
		object([]string{"selected", "role"}, map[string]any{"selected": map[string]any{"const": false}, "role": map[string]any{"type": "null"}}),
		object([]string{"selected", "role"}, map[string]any{"selected": map[string]any{"const": true}, "role": role}),
	}}
}

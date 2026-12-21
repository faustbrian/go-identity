package apikeyhttp

func userCreationMetadataSchema() any {
	value := metadataValueSchema().(map[string]any)
	value["description"] = "Original private creation fields for the explicitly selected owner profile: flat UTF-8 strings only, at most16 fields, bounded keys/values and4096 canonical JSON bytes. Omission retains historical creation intent; an explicit empty object binds empty metadata. Never permission or credential authority."
	return value
}

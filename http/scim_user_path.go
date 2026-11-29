package identityhttp

import (
	"net/http"
	"net/url"
	"strings"
)

const (
	scimUserPathPrefix         = "/scim/v2/Users/"
	scimGroupPathPrefix        = "/scim/v2/Groups/"
	scimSchemaPathPrefix       = "/scim/v2/Schemas/"
	scimResourceTypePathPrefix = "/scim/v2/ResourceTypes/"
)

func scimResourceOperationPrefix(op OperationDescriptor) string {
	if scimUserResourceOperation(op) {
		return scimUserPathPrefix
	}
	if op.Route.Path == scimGroupPathPrefix+"{resource_id}" {
		switch op.Record.OperationID {
		case "identity.scim.group-get":
			if op.Route.Method == http.MethodGet {
				return scimGroupPathPrefix
			}
		case "identity.scim.group-replace":
			if op.Route.Method == http.MethodPut {
				return scimGroupPathPrefix
			}
		case "identity.scim.group-patch":
			if op.Route.Method == http.MethodPatch {
				return scimGroupPathPrefix
			}
		case "identity.scim.group-delete":
			if op.Route.Method == http.MethodDelete {
				return scimGroupPathPrefix
			}
		}
	}
	if op.Route.Method == http.MethodGet {
		switch op.Record.OperationID {
		case "identity.scim.schema-get":
			if op.Route.Path == scimSchemaPathPrefix+"{schema_uri}" {
				return scimSchemaPathPrefix
			}
		case "identity.scim.resource-type-get":
			if op.Route.Path == scimResourceTypePathPrefix+"{resource_type_id}" {
				return scimResourceTypePathPrefix
			}
		}
	}
	return ""
}

func scimUserResourceOperation(op OperationDescriptor) bool {
	if op.Route.Path != scimUserPathPrefix+"{resource_id}" {
		return false
	}
	switch op.Record.OperationID {
	case "identity.scim.user-get":
		return op.Route.Method == http.MethodGet
	case "identity.scim.user-delete":
		return op.Route.Method == http.MethodDelete
	case "identity.scim.user-patch":
		return op.Route.Method == http.MethodPatch
	case "identity.scim.user-replace":
		return op.Route.Method == http.MethodPut
	default:
		return false
	}
}

func scimUserPathID(path string) string {
	return scimPathID(path, scimUserPathPrefix)
}

func scimResourcePath(path string) (prefix, id string) {
	if id = scimUserPathID(path); id != "" {
		return scimUserPathPrefix, id
	}
	if id = scimPathID(path, scimGroupPathPrefix); id != "" {
		return scimGroupPathPrefix, id
	}
	if id = scimSchemaPathID(path); id != "" {
		return scimSchemaPathPrefix, id
	}
	if id = scimPathID(path, scimResourceTypePathPrefix); id != "" {
		return scimResourceTypePathPrefix, id
	}
	return "", ""
}

func scimPathParameter(prefix string) string {
	switch prefix {
	case scimSchemaPathPrefix:
		return "schema_uri"
	case scimResourceTypePathPrefix:
		return "resource_type_id"
	default:
		return "resource_id"
	}
}

func scimSchemaPathID(path string) string {
	id, ok := strings.CutPrefix(path, scimSchemaPathPrefix)
	if !ok || !ascii(id, 2048, false) {
		return ""
	}
	suffix, urn := strings.CutPrefix(id, "urn:")
	namespace, name, colon := strings.Cut(suffix, ":")
	// The selected Schema route owns an unescaped URN segment, not URL
	// aliases or a generic resource ID. Preserve the literal name for lookup.
	if !urn || !colon || namespace == "" || name == "" || url.PathEscape(id) != id {
		return ""
	}
	return id
}

func scimPathID(path, prefix string) string {
	id, hasPrefix := strings.CutPrefix(path, prefix)
	if !hasPrefix || len(id) == 0 || len(id) > 128 || id == "." || id == ".." || id == ".search" {
		return ""
	}
	// The managed PostgreSQL owner issues URL-safe IDs. Accept one unreserved
	// segment without decoding it; neither SCIM's reserved Search endpoint nor
	// other URL delimiters can become a resource target through this route.
	for i := range len(id) {
		b := id[i]
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || strings.IndexByte("-._~", b) >= 0) {
			return ""
		}
	}
	return id
}

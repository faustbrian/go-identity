package identity

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type privacyPortableRowSchema struct {
	fields   []string
	required int
}

// The worker dispatch cannot make an internal owner or new field portable
// merely by labeling it as a different category. Credential-only owners
// have no row schema. New portable fields require an explicit V1 decision.
func portableRowSchema(category PrivacyExportCategory, owner string) privacyPortableRowSchema {
	switch category {
	case PrivacyExportIdentity:
		if owner == "identity" {
			return privacyPortableRowSchema{[]string{"id", "status", "name"}, 2}
		}
	case PrivacyExportAccounts:
		switch owner {
		case "identity", "identity/oauth", "sso":
			return privacyPortableRowSchema{[]string{"id", "provider", "created_at"}, 2}
		}
	case PrivacyExportIdentifiers:
		switch owner {
		case "identity/email", "identity/phone", "identity":
			return privacyPortableRowSchema{[]string{"identifier_id", "kind", "value", "verified", "primary", "verified_at"}, 5}
		}
	case PrivacyExportSessions:
		switch owner {
		case "identity/session", "identity/anonymous", "identity/impersonation":
			return privacyPortableRowSchema{[]string{"id", "created_at", "expires_at", "last_seen_at"}, 3}
		}
	case PrivacyExportDevices:
		switch owner {
		case "identity/mfa", "passkey", "webauthn", "identity/session":
			return privacyPortableRowSchema{[]string{"id", "kind", "created_at", "name", "last_used_at"}, 3}
		}
	case PrivacyExportOrganizations:
		if owner == "organization" {
			return privacyPortableRowSchema{[]string{"id", "name", "slug"}, 2}
		}
	case PrivacyExportMemberships:
		switch owner {
		case "organization", "scim/organization":
			return privacyPortableRowSchema{[]string{"id", "organization_id", "roles", "created_at"}, 3}
		}
	case PrivacyExportConsents:
		switch owner {
		case "oauth-server", "identity/oauth":
			return privacyPortableRowSchema{[]string{"id", "client_id", "scopes", "created_at", "expires_at"}, 4}
		}
	}
	return privacyPortableRowSchema{}
}

func projectPrivacyPortableRow(row PrivacyExportPortableRowV1, subject UserID, position uint64) (string, []byte, bool) {
	if row.ContributorID != "identity/i18n" {
		id, ok := validatePrivacyPortableRow(row, subject)
		return id, row.JSON, ok
	}
	if row.Category != PrivacyExportIdentity || len(row.JSON) > 256 || !utf8.Valid(row.JSON) {
		return "", nil, false
	}
	// This is the existing canonical journal document, not a public payload.
	// Versions/checkpoint participate in digest verification; only locale is
	// projected into the public identity section.
	var original struct {
		Checkpoint           uint64 `json:"checkpoint"`
		ConsentNoticeVersion uint64 `json:"consentNoticeVersion"`
		Locale               string `json:"locale"`
		Version              uint64 `json:"version"`
	}
	// The native journal reserves portable position 1 for an empty baseline.
	if json.Unmarshal(row.JSON, &original) != nil || original.Checkpoint != position || position < 2 || original.Version == 0 || original.Version >= position || original.ConsentNoticeVersion == 0 || !validPrivacyPortableLocale(original.Locale) {
		return "", nil, false
	}
	canonical, err := json.Marshal(original)
	if err != nil || !bytes.Equal(canonical, row.JSON) {
		return "", nil, false
	}
	output, err := json.Marshal(struct {
		ID     UserID `json:"id"`
		Locale string `json:"locale"`
	}{ID: subject, Locale: original.Locale})
	return string(subject), output, err == nil
}

func validatePrivacyPortableRow(row PrivacyExportPortableRowV1, subject UserID) (string, bool) {
	const maximumRowBytes = 32 << 10
	schema := portableRowSchema(row.Category, row.ContributorID)
	if len(schema.fields) == 0 || len(row.JSON) == 0 || len(row.JSON) > maximumRowBytes || !utf8.Valid(row.JSON) {
		return "", false
	}
	var values map[string]json.RawMessage
	if json.Unmarshal(row.JSON, &values) != nil || len(values) < schema.required || len(values) > len(schema.fields) {
		return "", false
	}
	var id string
	matched := 0
	canonical := make([]byte, 0, len(row.JSON))
	canonical = append(canonical, '{')
	for i, field := range schema.fields {
		value, present := values[field]
		if !present {
			if i < schema.required {
				return "", false
			}
			continue
		}
		encoder, ok := portableRowValue(row, field, value, subject)
		if !ok {
			return "", false
		}
		if i == 0 {
			// The first field of every schema is the validated opaque row ID.
			_ = json.Unmarshal(value, &id)
		}
		if matched > 0 {
			canonical = append(canonical, ',')
		}
		canonical = append(canonical, '"')
		canonical = append(canonical, field...)
		canonical = append(canonical, '"', ':')
		canonical = append(canonical, encoder...)
		matched++
	}
	// This simultaneously rejects unknown or duplicate keys, alternate key
	// casing/escapes, trailing material, and non-canonical field order.
	canonical = append(canonical, '}')
	if len(values) != matched || !bytes.Equal(canonical, row.JSON) {
		return "", false
	}
	if row.Category == PrivacyExportIdentifiers {
		verified := bytes.Equal(values["verified"], []byte("true"))
		primary := bytes.Equal(values["primary"], []byte("true"))
		_, timestamp := values["verified_at"]
		if primary && !verified || verified != timestamp {
			return "", false
		}
	}
	return id, true
}

func portableRowValue(row PrivacyExportPortableRowV1, field string, wire json.RawMessage, subject UserID) ([]byte, bool) {
	switch field {
	case "verified", "primary":
		return wire, bytes.Equal(wire, []byte("true")) || bytes.Equal(wire, []byte("false"))
	case "roles", "scopes":
		var values []string
		if json.Unmarshal(wire, &values) != nil || values == nil || len(values) > 128 {
			return nil, false
		}
		for i, value := range values {
			if !privacyPortableAtom(value) || i > 0 && value <= values[i-1] {
				return nil, false
			}
		}
		canonical, err := json.Marshal(values)
		return canonical, err == nil
	}
	var value string
	if json.Unmarshal(wire, &value) != nil || value == "" {
		return nil, false
	}
	valid := false
	switch field {
	case "id", "identifier_id", "provider", "organization_id", "client_id", "slug":
		valid = validDirectoryID(value)
		if field == "id" && row.Category == PrivacyExportIdentity {
			valid = value == string(subject)
		}
	case "status":
		valid = value == string(StatusActive)
	case "name":
		valid = len(value) <= 256
	case "value":
		valid = len(value) <= 512 && strings.IndexFunc(value, unicode.IsControl) == -1
	case "kind":
		if row.Category == PrivacyExportIdentifiers {
			switch row.ContributorID {
			case "identity/email":
				valid = value == "email"
			case "identity/phone":
				valid = value == "phone"
			case "identity":
				valid = value == "username"
			}
		} else {
			valid = value == "webauthn" || value == "passkey" || value == "totp" || value == "trusted-device"
		}
	case "created_at", "expires_at", "last_seen_at", "last_used_at", "verified_at":
		at, err := time.Parse(time.RFC3339Nano, value)
		valid = err == nil && at.UTC().Year() >= 1 && at.UTC().Format(time.RFC3339Nano) == value
	}
	if !valid {
		return nil, false
	}
	canonical, err := json.Marshal(value)
	return canonical, err == nil
}

func validPrivacyPortableLocale(value string) bool {
	// The native i18n reader owns canonicalization and accepts tags up to 64
	// bytes. Preserve that proven value; only enforce the transport shape here.
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for i, part := range strings.Split(value, "-") {
		if len(part) == 0 || len(part) > 8 || strings.IndexFunc(part, func(r rune) bool {
			return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (i == 0 || r < '0' || r > '9')
		}) != -1 {
			return false
		}
	}
	return true
}

func privacyPortableAtom(value string) bool {
	if len(value) == 0 || len(value) > 256 {
		return false
	}
	return strings.IndexFunc(value, func(r rune) bool { return r < '!' || r > '~' || r == '"' || r == '\\' }) == -1
}

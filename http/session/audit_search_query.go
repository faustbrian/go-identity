package sessionhttp

import (
	"encoding/json/v2"
	"net/url"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	identityhttp "github.com/faustbrian/go-identity/http"
)

type auditSearchQuery struct {
	from, to                                              time.Time
	limit                                                 uint32
	cursor                                                string
	eventTypes, actorIDs, subjectIDs, resourceIDs, fields []string
}

func decodeAuditSearchQuery(values url.Values) (auditSearchQuery, error) {
	invalid := identityhttp.DecodeError{}
	if len(values) < 5 || len(values) > 9 {
		return auditSearchQuery{}, invalid
	}
	// RequestDecoder caps the entire URL at 8192 bytes. Keep direct helper
	// calls bounded too, before allocating decoded predicate slices.
	remaining := 8192
	for name, members := range values {
		if len(members) != 1 {
			return auditSearchQuery{}, invalid
		}
		switch name {
		case "from", "to", "limit", "cursor", "eventTypes", "actorIDs", "subjectIDs", "resourceIDs", "fields":
		default:
			return auditSearchQuery{}, invalid
		}
		if len(name) > remaining {
			return auditSearchQuery{}, invalid
		}
		remaining -= len(name)
		if len(members[0]) > remaining {
			return auditSearchQuery{}, invalid
		}
		remaining -= len(members[0])
	}
	for _, name := range []string{"from", "to", "limit", "fields"} {
		if _, present := values[name]; !present {
			return auditSearchQuery{}, invalid
		}
	}

	from, fromOK := auditListInstant(values.Get("from"))
	to, toOK := auditListInstant(values.Get("to"))
	if !fromOK || !toOK || from.After(to) || to.Sub(from) > auditListMaximumRange {
		return auditSearchQuery{}, invalid
	}
	rawLimit := values.Get("limit")
	if len(rawLimit) < 1 || len(rawLimit) > 3 {
		return auditSearchQuery{}, invalid
	}
	limit, err := strconv.ParseUint(rawLimit, 10, 32)
	if err != nil || limit < 1 || limit > 500 || strconv.FormatUint(limit, 10) != rawLimit {
		return auditSearchQuery{}, invalid
	}
	cursor := values.Get("cursor")
	if _, present := values["cursor"]; present && cursor == "" {
		return auditSearchQuery{}, invalid
	}
	if !auditListCursor(cursor) {
		return auditSearchQuery{}, invalid
	}

	query := auditSearchQuery{from: from, to: to, limit: uint32(limit), cursor: cursor}
	for _, family := range []struct {
		name   string
		target *[]string
		valid  func(string) bool
	}{
		{"eventTypes", &query.eventTypes, validAuditSearchEventType},
		{"actorIDs", &query.actorIDs, validAuditSearchQueryID},
		{"subjectIDs", &query.subjectIDs, validAuditSearchQueryID},
		{"resourceIDs", &query.resourceIDs, validAuditSearchQueryID},
		{"fields", &query.fields, validAuditSearchQueryField},
	} {
		members, present := values[family.name]
		if !present {
			continue
		}
		maximum := 64 // reference/audit_search_spec.go: auditSearchMaxPredicateValues.
		if family.name == "fields" {
			maximum = 3 // Only the three registered ID projections are supported.
		}
		decoded, ok := decodeAuditSearchArray(members[0], maximum, family.valid)
		if !ok {
			return auditSearchQuery{}, invalid
		}
		*family.target = decoded
	}
	if len(query.eventTypes) == 0 && len(query.actorIDs) == 0 && len(query.subjectIDs) == 0 && len(query.resourceIDs) == 0 {
		return auditSearchQuery{}, invalid
	}
	return query, nil
}

func decodeAuditSearchArray(raw string, maximum int, valid func(string) bool) ([]string, bool) {
	var values []string
	// JSON v2 rejects malformed UTF-8 and unpaired UTF-16 surrogates rather
	// than silently replacing caller-supplied identity bytes.
	if err := json.Unmarshal([]byte(raw), &values); err != nil || len(values) == 0 || len(values) > maximum {
		return nil, false
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if !valid(value) {
			return nil, false
		}
		if _, duplicate := seen[value]; duplicate {
			return nil, false
		}
		seen[value] = struct{}{}
	}
	return values, true
}

func validAuditSearchEventType(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validAuditSearchQueryID(value string) bool {
	if len(value) < 1 || len(value) > 512 || !utf8.ValidString(value) {
		return false
	}
	for _, c := range value {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}

func validAuditSearchQueryField(value string) bool {
	return value == "actor.id" || value == "subject.id" || value == "resource.id"
}

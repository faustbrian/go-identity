package sessionhttp

import (
	"encoding/json/v2"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func auditSearchQueryFixture() url.Values {
	return url.Values{
		"from":     {"2026-01-01T00:00:00Z"},
		"to":       {"2026-02-01T00:00:00Z"},
		"limit":    {"500"},
		"fields":   {`["resource.id","actor.id","subject.id"]`},
		"actorIDs": {`["Åctor","Åctor"," actor "]`},
	}
}

func TestDecodeAuditSearchQueryPreservesExactValues(t *testing.T) {
	values := auditSearchQueryFixture()
	values.Set("cursor", "alc2.opaque_next-1")
	values.Set("eventTypes", `["z.event","a_1-2"]`)
	values.Set("subjectIDs", `["User","user"]`)
	values.Set("resourceIDs", `["/resource?x=1&y=two+three","\ud83d\ude80"]`)
	got, err := decodeAuditSearchQuery(values)
	if err != nil {
		t.Fatal(err)
	}
	if got.from != time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) || got.to != got.from.Add(31*24*time.Hour) || got.limit != 500 || got.cursor != "alc2.opaque_next-1" {
		t.Fatal("range, limit or versioned cursor changed")
	}
	for name, pair := range map[string][2][]string{
		"eventTypes":  {got.eventTypes, {"z.event", "a_1-2"}},
		"actorIDs":    {got.actorIDs, {"Åctor", "Åctor", " actor "}},
		"subjectIDs":  {got.subjectIDs, {"User", "user"}},
		"resourceIDs": {got.resourceIDs, {"/resource?x=1&y=two+three", "🚀"}},
		"fields":      {got.fields, {"resource.id", "actor.id", "subject.id"}},
	} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s did not preserve literal values and order", name)
		}
	}
}

func TestDecodeAuditSearchQueryValidBoundaries(t *testing.T) {
	for _, family := range []string{"eventTypes", "actorIDs", "subjectIDs", "resourceIDs"} {
		t.Run(family, func(t *testing.T) {
			values := auditSearchQueryFixture()
			values.Del("actorIDs")
			members := make([]string, 64)
			for i := range members {
				members[i] = "value." + strconv.Itoa(i)
			}
			encoded, err := json.Marshal(members)
			if err != nil {
				t.Fatal(err)
			}
			values.Set(family, string(encoded))
			values.Set("limit", "1")
			values.Set("from", "2026-01-01T00:00:00.000000001Z")
			values.Set("to", "2026-01-01T00:00:00.000000001Z")
			values.Set("fields", `["actor.id"]`)
			if _, err := decodeAuditSearchQuery(values); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, tc := range []struct{ name, key, value string }{
		{"512 byte ID", "actorIDs", `["` + strings.Repeat("é", 256) + `"]`},
		{"128 byte event", "eventTypes", `["` + strings.Repeat("a", 128) + `"]`},
		{"1024 byte cursor", "cursor", strings.Repeat("a", 1024)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := auditSearchQueryFixture()
			values.Set(tc.key, tc.value)
			if _, err := decodeAuditSearchQuery(values); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDecodeAuditSearchQueryRejectsShapeAndRange(t *testing.T) {
	for _, key := range []string{"from", "to", "limit", "fields"} {
		t.Run("missing "+key, func(t *testing.T) {
			values := auditSearchQueryFixture()
			values.Del(key)
			assertAuditSearchQueryInvalid(t, values)
		})
	}
	for _, key := range []string{"from", "to", "limit", "fields", "cursor", "actorIDs", "eventTypes", "subjectIDs", "resourceIDs"} {
		for _, members := range [][]string{nil, {}, {"one", "two"}} {
			t.Run("nonsingleton "+key+strconv.Itoa(len(members)), func(t *testing.T) {
				values := auditSearchQueryFixture()
				values[key] = members
				assertAuditSearchQueryInvalid(t, values)
			})
		}
	}
	for _, tc := range []struct{ key, value string }{
		{"From", "2026-01-01T00:00:00Z"}, {"unknown", "secret"},
		{"from", "0001-01-01T00:00:00Z"}, {"from", "2026-01-01t00:00:00Z"},
		{"from", "2026-01-01T00:00:00+00:00"}, {"from", "2026-01-01T00:00:00z"},
		{"from", "2026-01-01T00:00:00,1Z"}, {"from", "2026-01-01T00:00:00.1234567890Z"},
		{"to", "2026-02-01T00:00:00.000000001Z"}, {"to", "2025-12-31T23:59:59Z"},
		{"limit", "0"}, {"limit", "501"}, {"limit", "01"}, {"limit", "+1"},
		{"limit", "-1"}, {"limit", "1.0"}, {"limit", " 1"}, {"limit", ""},
		{"cursor", ""}, {"cursor", "bad+cursor"}, {"cursor", "bad/cursor"},
		{"cursor", strings.Repeat("a", 1025)}, {"cursor", strings.Repeat("a", 8193)},
	} {
		t.Run(tc.key+"/"+tc.value[:min(len(tc.value), 32)], func(t *testing.T) {
			values := auditSearchQueryFixture()
			values.Set(tc.key, tc.value)
			assertAuditSearchQueryInvalid(t, values)
		})
	}
	assertAuditSearchQueryInvalid(t, nil)
	values := auditSearchQueryFixture()
	values.Del("actorIDs")
	assertAuditSearchQueryInvalid(t, values)
}

func TestDecodeAuditSearchQueryRejectsMalformedArrays(t *testing.T) {
	for _, family := range []string{"fields", "eventTypes", "actorIDs", "subjectIDs", "resourceIDs"} {
		for _, raw := range []string{
			``, `[]`, `null`, `{}`, `"value"`, `[1]`, `[true]`, `[null]`, `[["value"]]`,
			`["value",]`, `["value"] trailing`, `["value"] ["other"]`,
			`["\ud800"]`, `["\udc00"]`, `["\ud800x"]`, "[\"\xff\"]",
			`[""]`, `["duplicate","duplicate"]`, `["a","\u0061"]`,
		} {
			t.Run(family+"/"+strconv.Quote(raw), func(t *testing.T) {
				values := auditSearchQueryFixture()
				values.Set(family, raw)
				assertAuditSearchQueryInvalid(t, values)
			})
		}
	}
	for _, family := range []string{"actorIDs", "subjectIDs", "resourceIDs"} {
		for _, raw := range []string{`["\u0000"]`, `["a\nb"]`, `["\u0085"]`, `["` + strings.Repeat("é", 257) + `"]`} {
			values := auditSearchQueryFixture()
			values.Set(family, raw)
			assertAuditSearchQueryInvalid(t, values)
		}
	}
	for _, raw := range []string{`["Upper"]`, `["a b"]`, `["a/b"]`, `["é"]`, `["` + strings.Repeat("a", 129) + `"]`} {
		values := auditSearchQueryFixture()
		values.Set("eventTypes", raw)
		assertAuditSearchQueryInvalid(t, values)
	}
	for _, raw := range []string{`["raw"]`, `["actor.id","actor.id"]`, `["Actor.id"]`, `["actor.id","subject.id","resource.id","raw"]`} {
		values := auditSearchQueryFixture()
		values.Set("fields", raw)
		assertAuditSearchQueryInvalid(t, values)
	}
	for _, family := range []string{"eventTypes", "actorIDs", "subjectIDs", "resourceIDs"} {
		members := make([]string, 65)
		for i := range members {
			members[i] = "value." + strconv.Itoa(i)
		}
		encoded, err := json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		values := auditSearchQueryFixture()
		values.Set(family, string(encoded))
		assertAuditSearchQueryInvalid(t, values)
	}
}

func TestDecodeAuditSearchQueryBoundsDirectHelperInput(t *testing.T) {
	values := auditSearchQueryFixture()
	values.Del("actorIDs")
	used := len("actorIDs") + len(`["id"]`)
	for key, members := range values {
		used += len(key) + len(members[0])
	}
	values.Set("actorIDs", strings.Repeat(" ", 8192-used)+`["id"]`)
	if _, err := decodeAuditSearchQuery(values); err != nil {
		t.Fatal("bounded strict JSON with insignificant whitespace rejected")
	}
	values.Set("actorIDs", " "+values.Get("actorIDs"))
	assertAuditSearchQueryInvalid(t, values)
}

func assertAuditSearchQueryInvalid(t *testing.T, values url.Values) {
	t.Helper()
	got, err := decodeAuditSearchQuery(values)
	if err == nil {
		t.Fatal("invalid query accepted")
	}
	if !reflect.DeepEqual(got, auditSearchQuery{}) {
		t.Fatal("invalid query returned partial input")
	}
	if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "value.") {
		t.Fatal("error disclosed query values")
	}
}

func FuzzDecodeAuditSearchQuery(f *testing.F) {
	for _, raw := range []string{`["actor"]`, `["\ud800"]`, `["🚀"]`, `[null]`, `[]`, `["a","a"]`} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		values := auditSearchQueryFixture()
		values.Set("actorIDs", raw)
		got, err := decodeAuditSearchQuery(values)
		if err != nil {
			if !reflect.DeepEqual(got, auditSearchQuery{}) {
				t.Fatal("partial result on failure")
			}
			return
		}
		var want []string
		if err := json.Unmarshal([]byte(raw), &want); err != nil {
			t.Fatal("accepted invalid JSON")
		}
		if !reflect.DeepEqual(got.actorIDs, want) {
			t.Fatal("changed literal values")
		}
		if len(got.actorIDs) == 0 || len(got.actorIDs) > 64 {
			t.Fatal("unbounded predicate")
		}
	})
}

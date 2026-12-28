package reference

import "testing"

// The sweep's continuation rule is written apart from resolve so it can catch
// a resolve bug: a ledger continues only as a prefix of the canonical history
// or of exactly one variant whose held prefix it holds.
func TestMigrationHistoryShapeContinuesOnlyUnambiguously(t *testing.T) {
	h := MigrationHistoryShapeForTest{
		Steps: []string{"1 base", "2 composing"},
		Variants: []MigrationVariantShapeForTest{
			{Steps: []string{"1 base", "2 original", "3 later"}, Held: 2},
			{Steps: []string{"1 base", "3 mfa", "4 late"}, Held: 2},
		},
	}
	for name, row := range map[string]struct {
		applied []string
		want    bool
	}{
		"fresh":                     {nil, true},
		"canonical prefix":          {[]string{"1 base"}, true},
		"canonical":                 {[]string{"1 base", "2 composing"}, true},
		"one variant":               {[]string{"1 base", "2 original"}, true},
		"other variant":             {[]string{"1 base", "3 mfa", "4 late"}, true},
		"no history":                {[]string{"1 base", "9 unknown"}, false},
		"longer than every history": {[]string{"1 base", "2 composing", "3 extra"}, false},
	} {
		if got := h.Continues(row.applied); got != row.want {
			t.Error(name, got)
		}
	}
	ambiguous := h
	ambiguous.Steps = []string{"1 other"}
	ambiguous.Variants = append(ambiguous.Variants, MigrationVariantShapeForTest{Steps: []string{"1 base", "2 original"}, Held: 2})
	if ambiguous.Continues([]string{"1 base", "2 original"}) {
		t.Fatal("a ledger that is a prefix of two variants continued")
	}
	short := h
	short.Steps = []string{"1 other"}
	if short.Continues([]string{"1 base"}) {
		t.Fatal("a ledger short of every variant's held prefix continued")
	}
}

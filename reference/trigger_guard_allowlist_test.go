package reference

import (
	"os"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// The trigger guard allowlist parses, and its baseline only shrinks against
// the base's allowlist named by TRIGGER_GUARD_BASE_ALLOWLIST (set by CI).
func TestTriggerGuardAllowlist(t *testing.T) {
	file, err := os.Open("trigger-guard-allowlist")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	list, err := readTriggerGuardAllowlist(file)
	if err != nil {
		t.Fatal(err)
	}
	basePath := os.Getenv("TRIGGER_GUARD_BASE_ALLOWLIST")
	if basePath == "" {
		return
	}
	baseFile, err := os.Open(basePath)
	if err != nil {
		t.Fatal(err)
	}
	defer baseFile.Close()
	base, err := readTriggerGuardAllowlist(baseFile)
	if err != nil {
		t.Fatal("base allowlist", err)
	}
	if grown := list.grownBaseline(base); len(grown) != 0 {
		t.Fatal("trigger guard baseline only shrinks; guard these or move them to [reviewed] with a reason:", grown)
	}
}

func TestTriggerGuardAllowlistParsing(t *testing.T) {
	for _, row := range []struct {
		name, text string
		valid      bool
	}{
		{"sections", "[reviewed]\na.b.c dropped by a later step\n[baseline]\na.b.d\na.b.e\n", true},
		{"reviewed needs a reason", "[reviewed]\na.b.c\n", false},
		{"baseline has no reason", "[baseline]\na.b.c why\n", false},
		{"unsorted", "[baseline]\na.b.e\na.b.d\n", false},
		{"duplicate", "[baseline]\na.b.d\na.b.d\n", false},
		{"both sections", "[reviewed]\na.b.c why\n[baseline]\na.b.c\n", false},
		{"outside a section", "a.b.c\n", false},
		{"malformed name", "[baseline]\na.b\n", false},
	} {
		_, err := readTriggerGuardAllowlist(strings.NewReader(row.text))
		if row.valid != (err == nil) {
			t.Fatal(row.name, err)
		}
	}
	base, _ := readTriggerGuardAllowlist(strings.NewReader("[baseline]\na.b.d\na.b.e\n"))
	shrunk, _ := readTriggerGuardAllowlist(strings.NewReader("[baseline]\na.b.e\n"))
	grown, _ := readTriggerGuardAllowlist(strings.NewReader("[baseline]\na.b.d\na.b.e\na.b.f\n"))
	if len(shrunk.grownBaseline(base)) != 0 || len(grown.grownBaseline(base)) != 1 {
		t.Fatal("baseline ratchet")
	}
}

// A guarded trigger may stay listed only as a [reviewed] guarded-by entry;
// [baseline] and other [reviewed] entries still fail when guarded.
func TestTriggerGuardViolationsExemptOnlyGuardedBy(t *testing.T) {
	list, err := readTriggerGuardAllowlist(strings.NewReader(`[reviewed]
a.b.plain dropped by a later step
identity.b.by guarded-by=identity_example@7 installed by a wider graph in populated upgrades
[baseline]
a.b.backlog
`))
	if err != nil {
		t.Fatal(err)
	}
	guards := map[string]map[migrations.Version][]migrationTrigger{"identity_example": {7: {{table: "b", name: "by"}}}}
	check := func(unguarded, guarded []string) []string {
		return triggerGuardViolationsWith(list, guards, unguarded, guarded)
	}
	if v := check(nil, []string{"identity.b.by"}); len(v) != 0 {
		t.Fatal("a guarded-by entry failed while its guard applies", v)
	}
	if v := check([]string{"identity.b.by"}, nil); len(v) != 0 {
		t.Fatal("a guarded-by entry failed without its history", v)
	}
	for _, name := range []string{"a.b.backlog", "a.b.plain"} {
		if v := check(nil, []string{name}); len(v) != 1 {
			t.Fatal("a guarded trigger still listed outside guarded-by passed", name, v)
		}
	}
	if v := check([]string{"a.b.new"}, nil); len(v) != 1 {
		t.Fatal("an unlisted unguarded trigger passed", v)
	}
	// The named history must guard the trigger, checked on every run, even
	// when the trigger is not in this composition.
	for _, wrong := range []map[string]map[migrations.Version][]migrationTrigger{
		{"identity_other": {7: {{table: "b", name: "by"}}}},
		{"identity_example": {8: {{table: "b", name: "by"}}}},
		{"identity_example": {7: {{table: "b", name: "other"}}}},
		{},
	} {
		if v := triggerGuardViolationsWith(list, wrong, nil, nil); len(v) != 1 {
			t.Fatal("a guarded-by entry whose history does not guard it passed", wrong, v)
		}
	}
	for _, malformed := range []string{"a.b.c guarded-by=ns", "a.b.c guarded-by=@7 why", "a.b.c guarded-by=ns@ why", "a.b.c guarded-by=ns@7"} {
		if _, err := readTriggerGuardAllowlist(strings.NewReader("[reviewed]\n" + malformed + "\n")); err == nil {
			t.Fatal("a malformed guarded-by entry parsed", malformed)
		}
	}
}

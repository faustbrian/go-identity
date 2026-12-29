package reference

import (
	"os"
	"strings"
	"testing"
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

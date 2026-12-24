package postgres

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The terminal erasure and the interim unattributed probe must name the
// same four purposes, and the list must not alias caller storage.
func TestAbortedPasswordPreparationPurposesMatchTheUnattributedProbe(t *testing.T) {
	purposes := abortedPasswordPreparationPurposes()
	if len(purposes) != 4 || passwordUnattributedPurposesSQL != "('"+strings.Join(purposes, "','")+"')" {
		t.Fatal("terminal erasure and the unattributed probe disagree on their purposes", purposes)
	}
	purposes[0] = "changed"
	if abortedPasswordPreparationPurposes()[0] == "changed" {
		t.Fatal("the purpose list aliases caller storage")
	}
	for _, purpose := range abortedPasswordPreparationPurposes() {
		if !abortedPasswordPreparationPurpose(purpose) {
			t.Fatal("a listed purpose is not erased", purpose)
		}
	}
	if abortedPasswordPreparationPurpose("identity.password.change") {
		t.Fatal("an attributed purpose was selected for terminal erasure")
	}
}

// Every production terminal write must carry the coordinator's selected
// custody; only tests may call the unselected package function.
func TestProductionTerminalWritesUseTheCoordinator(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	bare := regexp.MustCompile(`(^|[^.\w])terminalizeJournal\(`)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(source), "\n") {
			if bare.MatchString(line) && !strings.HasPrefix(line, "func terminalizeJournal(") && !strings.HasPrefix(line, "func (c *Coordinator) terminalizeJournal(") {
				t.Errorf("%s:%d writes a terminal without the coordinator's selected custody", file, i+1)
			}
		}
	}
}

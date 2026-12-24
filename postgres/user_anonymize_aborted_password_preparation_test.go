package postgres

import (
	"crypto/sha256"
	"encoding/hex"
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

// The exemption step follows the landed inline step without changing it.
func TestUserAnonymizeAbortedPasswordPreparationMigrationSteps(t *testing.T) {
	history, err := (UserAnonymizeAbortedPasswordPreparationMigrationSource{Version: 22, ExemptionVersion: 23}).Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Name() != "identity_aborted_password_preparation_erasure" || history[1].Name() != "identity_aborted_password_preparation_exemption" {
		t.Fatal("load both aborted preparation steps", err)
	}
	// Landed migration SQL never changes; pin both steps' bytes.
	for i, want := range []string{
		"b6ea293647de3975cc6484b9e10932c15c3c200869c888de6438c29cb09d88ff",
		"e4660d5ce5e9880c744bca308fbf3cc3ea33b2bb638ad1a1f035247689d83004",
	} {
		if got := sha256.Sum256([]byte(history[i].UpSQL())); hex.EncodeToString(got[:]) != want {
			t.Fatal("landed aborted preparation migration SQL changed", i)
		}
	}
	second := history[1].UpSQL()
	for _, required := range []string{"SET LOCAL lock_timeout='2s';", "requires its inline predecessor", "$exempt$" + abortedPasswordPreparationExemptSource() + "$exempt$", "AND NOT identity.aborted_password_preparation_exempt(OLD, NEW))"} {
		if !strings.Contains(second, required) {
			t.Error("exemption step lost an invariant:", required)
		}
	}
	for _, bad := range []UserAnonymizeAbortedPasswordPreparationMigrationSource{{Version: 1}, {Version: 2, ExemptionVersion: 2}} {
		if got, err := bad.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid versions produced history", bad)
		}
	}
}

package valkey

import (
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// clockLeadMarker builds a velocity marker whose replay_through PostgreSQL
// stamped at through, with a lease expiry 30 seconds later.
func clockLeadMarker(state, epoch string, through int64) []string {
	hour := time.Hour.Microseconds()
	return []string{state, epoch, "1", strings.Repeat("a", 32), strconv.FormatInt(through+(30*time.Second).Microseconds(), 10), strings.Repeat("b", 64), "0", strconv.FormatInt(through-hour, 10), strconv.FormatInt(through, 10), strconv.FormatInt(through-hour, 10), "3600000000"}
}

// Valkey TIME orders replay_through, a PostgreSQL clock_timestamp() stamp, only
// within identity.MaximumStampLead, as identity.DeadlineInstant does.
func TestScriptsOrderPostgreSQLCutWithinMaximumStampLead(t *testing.T) {
	through := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC).UnixMicro()
	lead := identity.MaximumStampLead.Microseconds()
	cases := []struct {
		name  string
		now   int64
		admit bool
	}{
		{"valkey trails by 100ms", through - (100 * time.Millisecond).Microseconds(), true},
		{"valkey trails by the full lead", through - lead, true},
		{"valkey trails beyond the lead", through - lead - 1, false},
		{"valkey after the cut", through + 1, true},
		{"at lease expiry", through + (30 * time.Second).Microseconds(), false},
	}
	epoch := strings.Repeat("1", 32)
	scripts := map[string]func(db *scriptDB) []string{
		"current_check": func(db *scriptDB) []string {
			marker := strings.Join(clockLeadMarker("confirmed", epoch, through), "|")
			db.strings["health"] = marker
			got, err := db.executeScript(currentCheckScript, []string{"health"}, []string{marker})
			if err != nil {
				t.Fatal(err)
			}
			return got
		},
		"publication": func(db *scriptDB) []string {
			fields := clockLeadMarker("published", epoch, through)
			replaying := "replaying|" + strings.Join(fields[1:5], "|")
			db.strings["fence"] = replaying
			got, err := db.executeScript(publicationScript, []string{"fence"}, []string{replaying, strings.Join(fields, "|")})
			if err != nil {
				t.Fatal(err)
			}
			return got
		},
		"confirmation": func(db *scriptDB) []string {
			fields := clockLeadMarker("confirmed", epoch, through)
			published := "published|" + strings.Join(fields[1:], "|")
			db.strings["fence"] = published
			got, err := db.executeScript(confirmationScript, []string{"fence"}, []string{published, strings.Join(fields, "|")})
			if err != nil {
				t.Fatal(err)
			}
			return got
		},
		"mutation": func(db *scriptDB) []string {
			plan := scriptPlan(t, "clock-lead", 1)
			fields := clockLeadMarker("confirmed", plan.epoch, through)
			db.strings[plan.keys[0]] = strings.Join(fields, "|")
			got, err := db.execute(plan)
			if err != nil {
				t.Fatal(err)
			}
			return got
		},
	}
	for name, run := range scripts {
		for _, c := range cases {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				db := newScriptDB()
				db.now = c.now
				got := run(db)
				if admitted := len(got) > 0 && got[0] != "unavailable"; admitted != c.admit {
					t.Fatalf("admitted=%v, want %v: %v", admitted, c.admit, got)
				}
			})
		}
	}
}

// The stampLead prelude must keep every script within the 8192-byte native
// request field bound (native_wire.go).
func TestScriptsWithStampLeadFitNativeFieldBound(t *testing.T) {
	for name, script := range map[string]string{"mutation": mutationScript, "current_check": currentCheckScript, "publication": publicationScript, "confirmation": confirmationScript} {
		if len(script) > 8192 || !strings.HasPrefix(script, "local stampLead = "+strconv.FormatInt(identity.MaximumStampLead.Microseconds(), 10)+" ") {
			t.Fatal(name, "script exceeds the native field bound or lacks the stamp lead", len(script))
		}
	}
}

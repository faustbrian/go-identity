package reference

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// triggerGuardAllowlist is reference/trigger-guard-allowlist: triggers in
// composed guard schemas that no migrationGuard names. [reviewed] entries
// were decided in review and carry a reason; [baseline] is the shrink-only
// backlog the trigger guard started from. Every other non-internal trigger
// in a composed guard schema must be guarded. A [reviewed] entry whose
// reason starts "guarded-by=<namespace>@<version>" names the history that
// guards the trigger where it is composed; such an entry alone may stay
// listed while that guard applies, for a composition that holds the trigger
// without the history (a database a wider graph migrated).
type triggerGuardAllowlist struct {
	reviewed map[string]string
	baseline []string
}

// readTriggerGuardAllowlist parses "schema.table.trigger reason" lines
// under [reviewed] and "schema.table.trigger" lines under [baseline]. Each
// section must be sorted and unique, and no trigger may be in both.
func readTriggerGuardAllowlist(r io.Reader) (triggerGuardAllowlist, error) {
	list := triggerGuardAllowlist{reviewed: map[string]string{}}
	section := ""
	var reviewed []string
	scanner := bufio.NewScanner(r)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		switch text {
		case "[reviewed]", "[baseline]":
			section = text
			continue
		}
		name, reason, _ := strings.Cut(text, " ")
		if strings.Count(name, ".") != 2 {
			return triggerGuardAllowlist{}, fmt.Errorf("line %d: want schema.table.trigger", line)
		}
		switch section {
		case "[reviewed]":
			if strings.TrimSpace(reason) == "" {
				return triggerGuardAllowlist{}, fmt.Errorf("line %d: reviewed entry needs a reason", line)
			}
			if by, ok := strings.CutPrefix(strings.TrimSpace(reason), "guarded-by="); ok {
				history, why, _ := strings.Cut(by, " ")
				if at := strings.LastIndex(history, "@"); at < 1 || at == len(history)-1 || strings.TrimSpace(why) == "" {
					return triggerGuardAllowlist{}, fmt.Errorf("line %d: want guarded-by=<namespace>@<version> <reason>", line)
				}
			}
			if _, dup := list.reviewed[name]; dup {
				return triggerGuardAllowlist{}, fmt.Errorf("line %d: duplicate %s", line, name)
			}
			list.reviewed[name] = strings.TrimSpace(reason)
			reviewed = append(reviewed, name)
		case "[baseline]":
			if reason != "" {
				return triggerGuardAllowlist{}, fmt.Errorf("line %d: baseline entries carry no reason", line)
			}
			list.baseline = append(list.baseline, name)
		default:
			return triggerGuardAllowlist{}, fmt.Errorf("line %d: entry outside a section", line)
		}
	}
	if err := scanner.Err(); err != nil {
		return triggerGuardAllowlist{}, err
	}
	for _, names := range [][]string{reviewed, list.baseline} {
		if !slices.IsSorted(names) || len(slices.Compact(slices.Clone(names))) != len(names) {
			return triggerGuardAllowlist{}, fmt.Errorf("each section must be sorted and unique")
		}
	}
	for _, name := range list.baseline {
		if _, both := list.reviewed[name]; both {
			return triggerGuardAllowlist{}, fmt.Errorf("%s is both reviewed and baseline", name)
		}
	}
	return list, nil
}

// guardedBy reports whether a [reviewed] entry names the history guarding it.
func (l triggerGuardAllowlist) guardedBy(name string) bool {
	return strings.HasPrefix(l.reviewed[name], "guarded-by=")
}

// guardedByHistory returns the namespace and version a guarded-by entry names.
func (l triggerGuardAllowlist) guardedByHistory(name string) (string, migrations.Version, bool) {
	by, ok := strings.CutPrefix(l.reviewed[name], "guarded-by=")
	if !ok {
		return "", 0, false
	}
	history, _, _ := strings.Cut(by, " ")
	at := strings.LastIndex(history, "@")
	version, err := strconv.ParseInt(history[at+1:], 10, 64)
	if at < 1 || err != nil {
		return "", 0, false
	}
	return history[:at], migrations.Version(version), true
}

// historyGuardsTrigger reports whether historyTriggerGuards lists the
// identity-schema trigger schema.table.name under namespace and version.
func historyGuardsTrigger(guards map[string]map[migrations.Version][]migrationTrigger, namespace string, version migrations.Version, name string) bool {
	for _, trigger := range guards[namespace][version] {
		if "identity."+trigger.table+"."+trigger.name == name {
			return true
		}
	}
	return false
}

// triggerGuardViolations checks one composition: every unguarded trigger is
// listed, and a guarded trigger is listed only as a [reviewed] guarded-by
// entry; [baseline] stays strict.
func triggerGuardViolations(list triggerGuardAllowlist, unguarded, guarded []string) []string {
	return triggerGuardViolationsWith(list, historyTriggerGuards, unguarded, guarded)
}

// triggerGuardViolationsWith fails closed on a guarded-by entry whose named
// history does not guard its trigger, on every run, whether or not the
// trigger is in this composition.
func triggerGuardViolationsWith(list triggerGuardAllowlist, guards map[string]map[migrations.Version][]migrationTrigger, unguarded, guarded []string) []string {
	var violations []string
	names := make([]string, 0, len(list.reviewed))
	for name := range list.reviewed {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !list.guardedBy(name) {
			continue
		}
		namespace, version, ok := list.guardedByHistory(name)
		if !ok || !historyGuardsTrigger(guards, namespace, version, name) {
			violations = append(violations, "guarded-by entry names a history that does not guard it: "+name+" "+list.reviewed[name])
		}
	}
	for _, name := range unguarded {
		if !list.contains(name) {
			violations = append(violations, "unguarded trigger "+name+": guard it, or list it under [reviewed] with a reason")
		}
	}
	for _, name := range guarded {
		if list.contains(name) && !list.guardedBy(name) {
			violations = append(violations, "guarded trigger still listed in trigger-guard-allowlist: "+name)
		}
	}
	return violations
}

func (l triggerGuardAllowlist) contains(name string) bool {
	_, reviewed := l.reviewed[name]
	return reviewed || slices.Contains(l.baseline, name)
}

// grownBaseline returns the baseline entries the base allowlist did not
// list: the backlog only shrinks.
func (l triggerGuardAllowlist) grownBaseline(base triggerGuardAllowlist) []string {
	var grown []string
	for _, name := range l.baseline {
		if !slices.Contains(base.baseline, name) {
			grown = append(grown, name)
		}
	}
	return grown
}

package reference

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"
)

// triggerGuardAllowlist is reference/trigger-guard-allowlist: triggers in
// composed guard schemas that no migrationGuard names. [reviewed] entries
// were decided in review and carry a reason; [baseline] is the shrink-only
// backlog the trigger guard started from. Every other non-internal trigger
// in a composed guard schema must be guarded.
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

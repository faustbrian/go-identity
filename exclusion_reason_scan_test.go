package identity_test

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// entropyExclusionReason reports whether an exclusion line rests its reason
// on randomness never failing. crypto/rand.Reader is a replaceable variable
// that identity.NewCommandID and its siblings read through io.ReadFull, so a
// failing source is reachable: its refusal needs a row that swaps the reader,
// not an exclusion.
func entropyExclusionReason(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return false
	}
	_, reason, found := strings.Cut(line, "  ")
	if !found {
		_, reason, _ = strings.Cut(line, "\t")
	}
	for _, premise := range []string{"NewCommandID", "NewSubjectID", "NewLifecycleEventID", "NewPreAuthTransactionID", "NewPrivacyExportJobID", "NewCascadeID", "crypto/rand", "rand.Reader"} {
		if strings.Contains(reason, premise) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(reason), "entropy")
}

// TestCoverageExclusionsDoNotAssumeEntropy fails on any .coverage-exclusions
// entry whose reason rests on an identity ID generator, crypto/rand,
// rand.Reader or entropy never failing.
func TestCoverageExclusionsDoNotAssumeEntropy(t *testing.T) {
	file, err := os.Open(".coverage-exclusions")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for number := 1; scanner.Scan(); number++ {
		if entropyExclusionReason(scanner.Text()) {
			t.Errorf(".coverage-exclusions:%d rests on randomness never failing; swap crypto/rand.Reader in a row instead", number)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
}

// TestEntropyExclusionReasonVerdicts pins the scan's verdicts, so a scan that
// matches nothing cannot pass silently.
func TestEntropyExclusionReasonVerdicts(t *testing.T) {
	for line, want := range map[string]bool{
		"a/b.go:F@1+2#3  identity.NewCommandID fails only when crypto/rand fails": true,
		"a/b.go:F@1+2#3  New fails only when crypto/rand fails":                   true,
		"a/b.go:F@1+2#3\tonly when rand.Reader returns an error":                  true,
		"a/b.go:F@1+2#3  NewSubjectID cannot fail":                                true,
		"a/b.go:F@1+2#3  NewPreAuthTransactionID cannot fail":                     true,
		"a/b.go:F@1+2#3  NewLifecycleEventID cannot fail":                         true,
		"a/b.go:F@1+2#3  the entropy source never runs dry":                       true,
		"a/b.go:F@1+2#3  NewPrivacyExportJobID cannot fail":                       true,
		"a/b.go:F@1+2#3  NewCascadeID cannot fail":                                true,
		"a/b.go:F@1+2#3  Entropy never runs out":                                  true,
		"a/b.go:F@1+2#3  only on ErrCommandIDEntropy":                             true,
		"a/b.go:F@1+2#3  json.Marshal of a struct of strings cannot fail":         false,
		"# a comment naming NewCommandID":                                         false,
		"":                                                                        false,
	} {
		if got := entropyExclusionReason(line); got != want {
			t.Errorf("%q: got %v, want %v", line, got, want)
		}
	}
}

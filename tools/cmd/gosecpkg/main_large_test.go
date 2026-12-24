package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/analyzers"
	"github.com/securego/gosec/v2/rules"
)

// TestDriverLoadsAPackagePastTheChunkLimit writes a package whose file names
// alone exceed go/packages' 16 KiB argument chunk and requires the driver to
// load and analyse all of it as one package.
func TestDriverLoadsAPackagePastTheChunkLimit(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/large\n\ngo 1.27.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	total := 0
	for i := 0; total < 20<<10; i++ {
		name := fmt.Sprintf("file_with_a_deliberately_long_name_%04d.go", i)
		total += len(name) + 1
		// Each file refers to the next file's declaration, so a fragment
		// missing any file fails to type-check.
		body := fmt.Sprintf("package large\n\nimport \"strconv\"\n\nfunc F%d() int { return G%d() }\n\nfunc G%d() int { n, _ := strconv.Atoi(%q); return n }\n", i, i, i, fmt.Sprint(i))
		if i > 0 {
			body += fmt.Sprintf("\nfunc H%d() int { return F%d() }\n", i, i-1)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Stock gosec must report the same issues on it, here none.
	config := gosec.NewConfig()
	stock := gosec.NewAnalyzer(config, false, true, false, 1, log.New(io.Discard, "", 0))
	stock.LoadRules(rules.Generate(false).RulesInfo())
	stock.LoadAnalyzers(analyzers.Generate(false).AnalyzersInfo())
	if err := stock.Process(nil, dir); err != nil {
		t.Fatal(err)
	}
	if issues, _, _ := stock.Report(); len(issues) != 0 {
		t.Fatalf("stock gosec issues on the large package: %d", len(issues))
	}
	got, err := scan(dir, []string{"./..."})
	if err != nil {
		t.Fatal(err)
	}
	if got.packages != 1 || got.errors != 0 || len(got.failures) != 0 || len(got.info.Issues) != 0 {
		t.Fatalf("packages=%d errors=%d failures=%q issues=%d %v", got.packages, got.errors, got.failures, len(got.info.Issues), got.info.Errors)
	}
	if got.info.Stats.NumFiles*len("file_with_a_deliberately_long_name_0000.go") < 16<<10 {
		t.Fatalf("scanned %d files, not past the chunk limit", got.info.Stats.NumFiles)
	}
}

func TestDriverScansEveryPackageOfThePattern(t *testing.T) {
	got, err := scan("testdata/sample", []string{"./..."})
	if err != nil {
		t.Fatal(err)
	}
	if got.packages != 2 {
		t.Fatalf("packages = %d, want 2", got.packages)
	}
	second := false
	for _, i := range got.info.Issues {
		second = second || strings.HasSuffix(filepath.ToSlash(i.File), "second/second.go") && i.RuleID == "G104"
	}
	if !second {
		t.Fatal("the second package was not analysed")
	}
}

// TestScanReportsARealLoadFailure scans a package that does not type-check
// and one that imports a missing package, and requires both the load errors
// and gosec's skipped SSA pass to surface, never a clean run.
func TestScanReportsARealLoadFailure(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod":         "module example.com/broken\n\ngo 1.27.0\n",
		"broken/a.go":    "package broken\n\nfunc A() int { return undefinedB() }\n",
		"fine/fine.go":   "package fine\n\nfunc F() int { return 1 }\n",
		"missing/doc.go": "package missing\n\nimport _ \"example.com/broken/nowhere\"\n",
	}
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := scan(dir, []string{"./..."})
	if err != nil {
		t.Fatal(err)
	}
	if got.errors == 0 {
		t.Fatal("a package that does not type-check reported no errors")
	}
	// gosec skips SSA for the broken package and only logs it; the driver
	// must turn that log line into a failure.
	ssa := false
	for _, failure := range got.failures {
		ssa = ssa || strings.HasPrefix(failure, "Error building the SSA representation of the package broken")
	}
	if !ssa {
		t.Fatalf("the skipped SSA pass was not reported as a failure: %q", got.failures)
	}
	failed := map[string]bool{}
	for file := range got.info.Errors {
		failed[filepath.Base(filepath.Dir(file))+"/"+filepath.Base(file)] = true
	}
	if !failed["broken/a.go"] {
		t.Fatalf("the type error was not reported: %v", got.info.Errors)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"./..."}, dir, &out, &errOut); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

// TestScanCountsAPackageThatFailsToLoad names one missing and one valid
// package; the missing one loads with no name and its error must count.
func TestScanCountsAPackageThatFailsToLoad(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":       "module example.com/partial\n\ngo 1.27.0\n",
		"fine/fine.go": "package fine\n\nfunc F() int { return 1 }\n",
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := scan(dir, []string{"./absent", "./fine"})
	if err != nil {
		t.Fatal(err)
	}
	if got.packages != 1 || got.errors == 0 {
		t.Fatalf("packages=%d errors=%d %v", got.packages, got.errors, got.info.Errors)
	}
	absent := false
	for key := range got.info.Errors {
		absent = absent || strings.Contains(key, "absent")
	}
	if !absent {
		t.Fatalf("the nameless package's error was not recorded: %v", got.info.Errors)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"./absent"}, dir, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "absent") || !strings.Contains(errOut.String(), "no package was scanned") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
}

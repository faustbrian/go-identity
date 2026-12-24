package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/analyzers"
	"github.com/securego/gosec/v2/rules"
)

func issueSet(info *gosec.ReportInfo) []string {
	var out []string
	for _, i := range info.Issues {
		out = append(out, fmt.Sprintf("%s:%s:%s", filepath.Base(i.File), i.Line, i.RuleID))
	}
	slices.Sort(out)
	return out
}

// TestDriverMatchesStockGosec runs stock gosec's own Process on a small
// module of two packages and requires the driver to report exactly the same
// issues.
func TestDriverMatchesStockGosec(t *testing.T) {
	dir, err := filepath.Abs("testdata/sample")
	if err != nil {
		t.Fatal(err)
	}
	config := gosec.NewConfig()
	config.SetGlobal(gosec.NoSecRequireRules, "true")
	config.SetGlobal(gosec.NoSecRequireJustification, "true")
	stock := gosec.NewAnalyzer(config, false, true, false, 1, log.New(io.Discard, "", 0))
	stock.LoadRules(rules.Generate(false).RulesInfo())
	stock.LoadAnalyzers(analyzers.Generate(false).AnalyzersInfo())
	if err := stock.Process(nil, dir, filepath.Join(dir, "second")); err != nil {
		t.Fatal(err)
	}
	issues, metrics, errs := stock.Report()
	want := issueSet(gosec.NewReportInfo(issues, metrics, errs))

	got, err := scan(dir, []string{"./..."})
	if err != nil {
		t.Fatal(err)
	}
	stockErrors := 0
	for _, list := range errs {
		stockErrors += len(list)
	}
	// The unjustified #nosec is reported as an error by both.
	if stockErrors != 1 || got.errors != stockErrors {
		t.Fatalf("errors: driver %d, stock %v", got.errors, errs)
	}
	if !slices.Equal(issueSet(got.info), want) {
		t.Fatalf("driver issues %v, stock gosec %v", issueSet(got.info), want)
	}
	// An AST rule (G104) and an SSA analyzer (G115) both reach the driver.
	for _, rule := range []string{"G104", "G115"} {
		if !slices.ContainsFunc(want, func(s string) bool { return strings.HasSuffix(s, ":"+rule) }) {
			t.Fatalf("the sample no longer exercises %s: %v", rule, want)
		}
	}
	for _, s := range want {
		if strings.HasPrefix(s, "generated.go:") {
			t.Fatalf("a generated file was reported: %s", s)
		}
	}
	// Both #nosec annotations count: gosec counts them before validating
	// the justification.
	if got.info.Stats.NumNosec != metrics.NumNosec || got.info.Stats.NumNosec != 2 {
		t.Fatalf("suppressions = %d, stock %d, want 2", got.info.Stats.NumNosec, metrics.NumNosec)
	}
}

func TestRunExitsOneOnIssues(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"./..."}, "testdata/sample", &out, &errOut); code != 1 || errOut.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("G104")) {
		t.Fatalf("report lacks the G104 finding:\n%s", out.String())
	}
}

func TestFailureLogCountsAnalysisFailures(t *testing.T) {
	logs := &failureLog{}
	logger := log.New(logs, "", 0)
	logger.Println("Checking package: sample")
	logger.Print("Error building the SSA representation of the package sample: no ssa result")
	logger.Printf("Panic when running SSA analyzer on package: sample. Panic: boom\nStack trace:\n...")
	logger.Printf("Error running analyzer %s: %s\n", "G115", "failed")
	logger.Printf("Rule error: %v => %s (%s:%d)\n", "*rules.x", "bad", "a.go", 3)
	_, _ = logs.Write([]byte("Error waiting for analyzers: partial"))
	got := logs.flush()
	if len(got) != 5 {
		t.Fatalf("failures = %d %q", len(got), got)
	}
}

func TestRunFailsWhenNothingIsScanned(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"./nothing/..."}, "testdata/sample", &out, &errOut); code != 2 || !bytes.Contains(errOut.Bytes(), []byte("no package was scanned")) {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
}

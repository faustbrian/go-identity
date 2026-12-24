// Command gosecpkg runs gosec's rules and analyzers over packages loaded by
// package pattern.
//
// Stock gosec loads each package by passing every one of its files to
// go/packages, which splits arguments longer than about 16 KiB into
// separate partial loads. A package whose file names exceed that limit is
// then type-checked in fragments, reported as loader errors, and only
// partly analysed. Loading by pattern keeps each package whole.
//
// The configuration is fixed to this repository's policy: every #nosec must
// name its rules and give a justification, generated files are excluded and
// tests are not scanned. It exits 1 when gosec reports an issue, an invalid
// #nosec, a package that fails to load, or an analysis pass that failed (an
// SSA build failure or panic, or an analyzer or rule error, which gosec
// itself only logs). It exits 2 on a setup error or when no package matched.
package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/analyzers"
	"github.com/securego/gosec/v2/report"
	"github.com/securego/gosec/v2/rules"
	"golang.org/x/tools/go/packages"
)

func main() { os.Exit(run(os.Args[1:], "", os.Stdout, os.Stderr)) }

// result is one scan: the reported issues, every error (package load errors
// and invalid #nosec annotations), and every analysis failure gosec only logs.
type result struct {
	info     *gosec.ReportInfo
	errors   int
	failures []string
	packages int
}

// analysisFailurePrefixes are the gosec v2.29 log lines that mean part of a
// package was not analysed: an SSA build failure or panic, an analyzer or
// rule that returned an error. gosec logs them and carries on, which would
// otherwise hide every finding the failed pass would have reported.
//
// Not every failure reaches the log: the G602 slice-bounds analyzer recovers
// its own panics and returns no result and no error, so a G602 pass that
// panicked is indistinguishable from a clean one. That is a gosec
// limitation this driver cannot detect.
var analysisFailurePrefixes = []string{
	"Error building the SSA representation",
	"Panic when running SSA analyzer",
	"Error running analyzer",
	"Error waiting for analyzers",
	"Rule error:",
}

// failureLog collects gosec's log lines that report an analysis failure.
type failureLog struct {
	mu       sync.Mutex
	buffer   bytes.Buffer
	failures []string
}

func (l *failureLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buffer.Write(p)
	for {
		line, err := l.buffer.ReadString('\n')
		if err != nil {
			// Keep a partial line for the next write.
			l.buffer.Reset()
			l.buffer.WriteString(line)
			return len(p), nil
		}
		l.record(strings.TrimRight(line, "\n"))
	}
}

func (l *failureLog) record(line string) {
	for _, prefix := range analysisFailurePrefixes {
		if strings.HasPrefix(line, prefix) {
			l.failures = append(l.failures, line)
			return
		}
	}
}

// flush records a final line that had no newline.
func (l *failureLog) flush() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if rest := l.buffer.String(); rest != "" {
		l.record(rest)
		l.buffer.Reset()
	}
	return l.failures
}

// scan loads patterns from dir by package pattern and runs every gosec rule
// and analyzer over each package.
func scan(dir string, patterns []string) (result, error) {
	config := gosec.NewConfig()
	config.SetGlobal(gosec.NoSecRequireRules, "true")
	config.SetGlobal(gosec.NoSecRequireJustification, "true")
	logs := &failureLog{}
	analyzer := gosec.NewAnalyzer(config, false, true, false, 1, log.New(logs, "", 0))
	analyzer.LoadRules(rules.Generate(false).RulesInfo())
	analyzer.LoadAnalyzers(analyzers.Generate(false).AnalyzersInfo())
	pkgs, err := packages.Load(&packages.Config{Mode: gosec.LoadMode, Dir: dir}, patterns...)
	if err != nil {
		return result{}, fmt.Errorf("load packages: %w", err)
	}
	loadErrors := map[string][]gosec.Error{} // package load errors, then the analyzer's own
	count, scanned := 0, 0
	for _, pkg := range pkgs {
		if pkg.Name == "" {
			// A package without a name failed to load at all; its errors
			// still count, though there is nothing to analyse.
			for _, e := range pkg.Errors {
				loadErrors[pkg.PkgPath] = append(loadErrors[pkg.PkgPath], *gosec.NewError(0, 0, e.Error()))
				count++
			}
			continue
		}
		scanned++
		errs, err := gosec.ParseErrors(pkg)
		if err != nil {
			return result{}, fmt.Errorf("parse errors of %s: %w", pkg.PkgPath, err)
		}
		for file, list := range errs {
			loadErrors[file] = append(loadErrors[file], list...)
			count += len(list)
		}
		analyzer.CheckRules(pkg)
		analyzer.CheckAnalyzers(pkg)
	}
	issues, metrics, reported := analyzer.Report()
	for file, list := range reported {
		loadErrors[file] = append(loadErrors[file], list...)
		count += len(list)
	}
	// As stock gosec reports, count only the issues left after suppression.
	metrics.NumFound = len(issues)
	sort.Slice(issues, func(i, j int) bool {
		if issues[i].File != issues[j].File {
			return issues[i].File < issues[j].File
		}
		return issues[i].Line < issues[j].Line
	})
	return result{info: gosec.NewReportInfo(issues, metrics, loadErrors), errors: count, failures: logs.flush(), packages: scanned}, nil
}

func run(args []string, dir string, stdout, stderr io.Writer) int {
	patterns := args
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	out, err := scan(dir, patterns)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "gosecpkg:", err)
		return 2
	}
	if out.packages == 0 {
		printLoadErrors(stderr, out.info.Errors)
		_, _ = fmt.Fprintln(stderr, "gosecpkg: no package was scanned for", strings.Join(patterns, " "))
		return 2
	}
	if err := report.CreateReport(stdout, "text", false, nil, out.info); err != nil {
		_, _ = fmt.Fprintln(stderr, "gosecpkg: report:", err)
		return 2
	}
	for _, failure := range out.failures {
		_, _ = fmt.Fprintln(stderr, "gosecpkg: analysis failure:", failure)
	}
	if len(out.info.Issues) > 0 || out.errors > 0 || len(out.failures) > 0 {
		return 1
	}
	return 0
}

// printLoadErrors writes every collected error, sorted by file, so a run
// that scanned nothing still says why.
func printLoadErrors(w io.Writer, errs map[string][]gosec.Error) {
	files := make([]string, 0, len(errs))
	for file := range errs {
		files = append(files, file)
	}
	sort.Strings(files)
	for _, file := range files {
		for _, e := range errs[file] {
			_, _ = fmt.Fprintf(w, "gosecpkg: %s: %s\n", file, e.Err)
		}
	}
}

// Command covmerge merges Go coverage profiles from several CI jobs and
// reports statement coverage per module.
//
// Usage: covmerge -root DIR -floors FILE -out DIR PROFILE...
//
// A block counts as covered when any profile covered it. Each block is
// attributed to the module whose path is the longest prefix of its import
// path, with modules read from every go.mod under -root. The report is a
// Markdown table on stdout; -out receives one merged profile per module. With
// -floors it marks each module against its floor, a "dir = percent" line per
// module keyed by the module's directory relative to -root ("." for the
// root), and exits 1 when -enforce is set and a module falls below it.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type block struct {
	statements int
	covered    bool
}

func main() {
	root := flag.String("root", ".", "repository root holding the go.mod files")
	floors := flag.String("floors", "", "file of module-directory = percent floors")
	out := flag.String("out", "", "directory receiving one merged profile per module")
	enforce := flag.Bool("enforce", false, "exit 1 when a module falls below its floor")
	flag.Parse()
	if err := run(os.Stdout, *root, *floors, *out, *enforce, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "covmerge:", err)
		os.Exit(1)
	}
}

func run(w io.Writer, root, floorsFile, out string, enforce bool, profiles []string) error {
	if len(profiles) == 0 {
		return errors.New("no coverage profiles")
	}
	modules, err := readModules(root)
	if err != nil {
		return err
	}
	blocks := map[string]block{}
	for _, name := range profiles {
		if err := mergeProfile(name, blocks); err != nil {
			return err
		}
	}
	floors := map[string]float64{}
	if floorsFile != "" {
		if floors, err = readFloors(floorsFile); err != nil {
			return err
		}
	}
	return report(w, modules, blocks, floors, out, enforce)
}

// readModules maps each module path to its directory relative to root.
func readModules(root string) (map[string]string, error) {
	modules := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || d.Name() == ".git" || path != root && d.Name() == "tools" && filepath.Dir(path) == root) {
			return filepath.SkipDir
		}
		if d.Name() != "go.mod" {
			return nil
		}
		module, err := modulePath(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		modules[module] = filepath.ToSlash(rel)
		return nil
	})
	if err == nil && len(modules) == 0 {
		err = errors.New("no go.mod under root")
	}
	return modules, err
}

func modulePath(goMod string) (string, error) {
	file, err := os.Open(goMod)
	if err != nil {
		return "", err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if line := strings.TrimSpace(scanner.Text()); strings.HasPrefix(line, "module ") {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "module ")), `"`), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s names no module", goMod)
}

// mergeProfile adds one profile's blocks; a block is keyed by its file and
// position, so the same block from two jobs is counted once.
func mergeProfile(name string, blocks map[string]block) error {
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for line := 1; scanner.Scan(); line++ {
		text := scanner.Text()
		if line == 1 {
			if !strings.HasPrefix(text, "mode: ") {
				return fmt.Errorf("%s: not a coverage profile", name)
			}
			continue
		}
		fields := strings.Fields(text)
		if len(fields) != 3 || !strings.Contains(fields[0], ":") {
			return fmt.Errorf("%s:%d: malformed block", name, line)
		}
		statements, err := strconv.Atoi(fields[1])
		if err != nil || statements < 0 {
			return fmt.Errorf("%s:%d: malformed statement count", name, line)
		}
		count, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || count < 0 {
			return fmt.Errorf("%s:%d: malformed hit count", name, line)
		}
		prior, seen := blocks[fields[0]]
		if seen && prior.statements != statements {
			return fmt.Errorf("%s:%d: block %s has %d statements, another profile %d", name, line, fields[0], statements, prior.statements)
		}
		blocks[fields[0]] = block{statements: statements, covered: prior.covered || count > 0}
	}
	return scanner.Err()
}

func readFloors(name string) (map[string]float64, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	floors := map[string]float64{}
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		module, value, ok := strings.Cut(text, "=")
		percent, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if !ok || err != nil || percent < 0 || percent > 100 {
			return nil, fmt.Errorf("%s:%d: want module = percent", name, line)
		}
		floors[strings.Trim(strings.TrimSpace(module), `"`)] = percent
	}
	return floors, scanner.Err()
}

func owner(file string, modules map[string]string) string {
	best := ""
	for module := range modules {
		if (strings.HasPrefix(file, module+"/") || file == module) && len(module) > len(best) {
			best = module
		}
	}
	return best
}

func report(w io.Writer, modules map[string]string, blocks map[string]block, floors map[string]float64, out string, enforce bool) error {
	type total struct{ covered, statements int }
	totals := map[string]*total{}
	byModule := map[string][]string{}
	for key, b := range blocks {
		file, _, _ := strings.Cut(key, ":")
		module := owner(file, modules)
		if module == "" {
			return fmt.Errorf("block %s belongs to no module", key)
		}
		t := totals[module]
		if t == nil {
			t = &total{}
			totals[module] = t
		}
		t.statements += b.statements
		if b.covered {
			t.covered += b.statements
		}
		byModule[module] = append(byModule[module], key)
	}
	names := make([]string, 0, len(totals))
	for module := range totals {
		names = append(names, module)
	}
	sort.Slice(names, func(i, j int) bool { return modules[names[i]] < modules[names[j]] })
	fmt.Fprintln(w, "| Module | Statements | Covered | Floor | Status |")
	fmt.Fprintln(w, "|---|---:|---:|---:|---|")
	below := false
	for _, module := range names {
		t := totals[module]
		percent := 100.0
		if t.statements > 0 {
			percent = float64(t.covered) * 100 / float64(t.statements)
		}
		floor, hasFloor := floors[modules[module]]
		status, floorText := "no floor", "-"
		if hasFloor {
			floorText = fmt.Sprintf("%.1f%%", floor)
			status = "ok"
			if percent+1e-9 < floor {
				status, below = "below floor", true
			}
		}
		fmt.Fprintf(w, "| %s | %d | %.1f%% | %s | %s |\n", modules[module], t.statements, percent, floorText, status)
		if out != "" {
			if err := writeProfile(out, modules[module], byModule[module], blocks); err != nil {
				return err
			}
		}
	}
	if enforce && below {
		return errors.New("a module fell below its coverage floor")
	}
	return nil
}

func writeProfile(out, dir string, keys []string, blocks map[string]block) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("mode: set\n")
	for _, key := range keys {
		hit := 0
		if blocks[key].covered {
			hit = 1
		}
		fmt.Fprintf(&b, "%s %d %d\n", key, blocks[key].statements, hit)
	}
	name := strings.ReplaceAll(dir, "/", "_")
	if name == "." {
		name = "root"
	}
	return os.WriteFile(filepath.Join(out, name+".out"), []byte(b.String()), 0o644)
}

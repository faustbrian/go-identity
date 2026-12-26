package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Two jobs covering different blocks of the same module merge into one
// count; a nested module keeps its own blocks; floors mark the module.
func TestMergeAttributesBlocksToTheLongestModule(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	writeFile(t, filepath.Join(root, "sub", "go.mod"), "module example.com/root/sub\n")
	writeFile(t, filepath.Join(root, "tools", "go.mod"), "module example.com/root/tools\n")
	unit := filepath.Join(root, "unit.out")
	writeFile(t, unit, "mode: atomic\nexample.com/root/a.go:1.1,2.1 3 1\nexample.com/root/a.go:3.1,4.1 1 0\nexample.com/root/sub/b.go:1.1,2.1 2 0\n")
	integration := filepath.Join(root, "integration.out")
	writeFile(t, integration, "mode: set\nexample.com/root/a.go:3.1,4.1 1 1\nexample.com/root/sub/b.go:1.1,2.1 2 0\n")
	floors := filepath.Join(root, "floors")
	writeFile(t, floors, "# floors\n. = 100\nsub = 10\n")
	var b strings.Builder
	out := filepath.Join(root, "merged")
	if err := run(&b, root, floors, out, true, []string{unit, integration}); err == nil {
		t.Fatal("a module below its floor passed with -enforce")
	}
	got := b.String()
	for _, want := range []string{"| . | 4 | 100.0% | 100.0% | ok |", "| sub | 2 | 0.0% | 10.0% | below floor |"} {
		if !strings.Contains(got, want) {
			t.Fatalf("report lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "tools") {
		t.Fatal("the tools module was reported")
	}
	merged, err := os.ReadFile(filepath.Join(out, "root.out"))
	if err != nil || !strings.Contains(string(merged), "example.com/root/a.go:3.1,4.1 1 1") {
		t.Fatal("the merged profile did not keep the covered block", err)
	}
	b.Reset()
	if err := run(&b, root, floors, "", false, []string{unit, integration}); err != nil {
		t.Fatal("report-only mode failed", err)
	}
}

func TestMergeRefusesMalformedOrConflictingProfiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	for name, content := range map[string]string{
		"no mode":  "example.com/root/a.go:1.1,2.1 3 1\n",
		"fields":   "mode: set\nexample.com/root/a.go:1.1,2.1 3\n",
		"negative": "mode: set\nexample.com/root/a.go:1.1,2.1 -3 1\n",
		"foreign":  "mode: set\nexample.org/other/a.go:1.1,2.1 3 1\n",
	} {
		profile := filepath.Join(root, "p.out")
		writeFile(t, profile, content)
		var b strings.Builder
		if err := run(&b, root, "", "", false, []string{profile}); err == nil {
			t.Fatal(name, "was accepted")
		}
	}
	first, second := filepath.Join(root, "1.out"), filepath.Join(root, "2.out")
	writeFile(t, first, "mode: set\nexample.com/root/a.go:1.1,2.1 3 1\n")
	writeFile(t, second, "mode: set\nexample.com/root/a.go:1.1,2.1 4 1\n")
	var b strings.Builder
	if err := run(&b, root, "", "", false, []string{first, second}); err == nil {
		t.Fatal("profiles disagreeing on a block's statements were merged")
	}
	if err := run(&b, root, "", "", false, nil); err == nil {
		t.Fatal("no profiles was accepted")
	}
}

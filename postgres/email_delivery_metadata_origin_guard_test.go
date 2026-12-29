package postgres

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The email export's origin binding reads subject_id, purpose and
// origin_command_id of public.capability_identity_one_use. The capability
// schema does not make them immutable, so no writer in this repository may
// rewrite them or delete the row; the export's FOR SHARE covers writers
// elsewhere only for the duration of one export.
func TestNoWriterRewritesOneUseOriginColumns(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repository root with go.work not found")
		}
		dir = parent
	}
	update := regexp.MustCompile(`(?is)UPDATE\s+(public\.)?capability_identity_one_use\s+SET\s+([^` + "`" + `]*?)\s+WHERE`)
	deletion := regexp.MustCompile(`(?i)DELETE\s+FROM\s+(public\.)?capability_identity_one_use`)
	origin := regexp.MustCompile(`(?i)\b(subject_id|purpose|origin_command_id)\s*=`)
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); path != dir && (strings.HasPrefix(n, ".") || n == "vendor" || n == "testdata" || n == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if deletion.Match(source) {
			t.Error(path, "deletes one-use capability rows the email export binds through")
		}
		for _, m := range update.FindAllSubmatch(source, -1) {
			if origin.Match(m[2]) {
				t.Error(path, "rewrites a one-use origin column:", string(m[2]))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

package identity_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// flushErrorHookAllowlist names, as "path:function", reviewed httpsnoop
// hook sets that hook WriteHeader, Flush or FlushError without both Flush
// and FlushError.
var flushErrorHookAllowlist = map[string]string{
	"http/email/address_delivery.go:addressPipeline.ServeHTTP": "DEVELOP-9453 reworks this guard's commit decision and adds its FlushError hook",
}

// TestHTTPSnoopGuardsHookFlushError fails on any httpsnoop.Hooks literal in
// a non-test Go file of this repository that hooks WriteHeader, Flush or
// FlushError without hooking both Flush and FlushError, and on any allowlist
// entry that no longer names such a literal. Behind a writer with FlushError and no http.Flusher,
// httpsnoop installs no Flush hook and passes FlushError straight through,
// so http.ResponseController.Flush would commit past any guard that does
// not hook FlushError itself.
func TestHTTPSnoopGuardsHookFlushError(t *testing.T) {
	var found []string
	flagged := map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				name = receiverName(fn.Recv.List[0].Type) + "." + name
			}
			for _, pos := range unguardedFlushErrorHooks(fn.Body) {
				site := filepath.ToSlash(path) + ":" + name
				flagged[site] = true
				if _, ok := flushErrorHookAllowlist[site]; !ok {
					found = append(found, fset.Position(pos).String()+" ("+site+")")
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for site := range flushErrorHookAllowlist {
		if !flagged[site] {
			found = append(found, "stale allowlist entry, the site no longer exists or now hooks both: "+site)
		}
	}
	slices.Sort(found)
	for _, f := range found {
		t.Errorf("httpsnoop hooks without Flush and FlushError: %s", f)
	}
}

// TestFlushErrorHookScanFindsUnguardedHooks pins the scan's verdicts on small
// sources, so a scan that matches nothing cannot pass silently.
func TestFlushErrorHookScanFindsUnguardedHooks(t *testing.T) {
	for src, want := range map[string]int{
		`httpsnoop.Hooks{Flush: f}`:                                1,
		`httpsnoop.Hooks{WriteHeader: f}`:                          1,
		`httpsnoop.Hooks{Flush: f, FlushError: g}`:                 0,
		`httpsnoop.Hooks{WriteHeader: f, FlushError: g}`:           1,
		`httpsnoop.Hooks{FlushError: g}`:                           1,
		`httpsnoop.Hooks{WriteHeader: f, Flush: g, FlushError: h}`: 0,
		`httpsnoop.Hooks{Write: f}`:                                0,
		`other.Hooks{Flush: f}`:                                    0,
	} {
		body, err := parser.ParseExpr(src)
		if err != nil {
			t.Fatal(src, err)
		}
		block := &ast.BlockStmt{List: []ast.Stmt{&ast.ExprStmt{X: body}}}
		if got := len(unguardedFlushErrorHooks(block)); got != want {
			t.Errorf("%s: found %d hook sets, want %d", src, got, want)
		}
	}
}

// unguardedFlushErrorHooks returns the positions of httpsnoop.Hooks literals
// in body that hook WriteHeader, Flush or FlushError without both Flush and
// FlushError. A guard that holds or rewrites the status must see every flush
// path: http.Flusher.Flush and http.ResponseController's FlushError.
func unguardedFlushErrorHooks(body *ast.BlockStmt) []token.Pos {
	var out []token.Pos
	ast.Inspect(body, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		sel, ok := lit.Type.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Hooks" {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "httpsnoop" {
			return true
		}
		keys := map[string]bool{}
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if key, ok := kv.Key.(*ast.Ident); ok {
					keys[key.Name] = true
				}
			}
		}
		if (keys["WriteHeader"] || keys["Flush"] || keys["FlushError"]) && !(keys["Flush"] && keys["FlushError"]) {
			out = append(out, lit.Pos())
		}
		return true
	})
	return out
}

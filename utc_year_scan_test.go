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

// utcYearAllowlist names, as "path:function", the reviewed functions whose
// Year() range comparison is not taken on a UTC value.
var utcYearAllowlist = map[string]string{}

// TestYearRangeChecksUseUTC fails on any Year() range comparison in a
// non-test Go file of this repository whose receiver is not a .UTC() call or
// a variable assigned from one in the same function. A time checked in its
// own zone and then written in UTC can pass a 1..9999 bound locally and fall
// outside it in UTC, so every such bound must be taken in UTC.
func TestYearRangeChecksUseUTC(t *testing.T) {
	var found []string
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
			for _, pos := range localYearChecks(fn.Body) {
				site := filepath.ToSlash(path) + ":" + name
				if _, ok := utcYearAllowlist[site]; !ok {
					found = append(found, fset.Position(pos).String()+" ("+site+")")
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(found)
	for _, f := range found {
		t.Errorf("Year() range check outside UTC: %s", f)
	}
}

// TestYearRangeScanFindsLocalChecks pins the scan's verdicts on small
// sources, so a scan that matches nothing cannot pass silently.
func TestYearRangeScanFindsLocalChecks(t *testing.T) {
	for src, want := range map[string]int{
		`t.Year() > 9999`:                                           1,
		`t.Year() >= 1 && t.Year() <= 9999`:                         2,
		`t.UTC().Year() > 9999`:                                     0,
		`func() bool { u := t.UTC(); return u.Year() < 1 }()`:       0,
		`func() bool { a, u := 1, t.UTC(); return u.Year() < 1 }()`: 0,
		`func() bool { u := t; return u.Year() < 1 }()`:             1,
		`t.Year() == 2026`:                                          0,
	} {
		body, err := parser.ParseExpr(src)
		if err != nil {
			t.Fatal(src, err)
		}
		block := &ast.BlockStmt{List: []ast.Stmt{&ast.ExprStmt{X: body}}}
		if got := len(localYearChecks(block)); got != want {
			t.Errorf("%s: found %d checks, want %d", src, got, want)
		}
	}
}

// localYearChecks returns the positions of Year() range comparisons in body
// whose receiver is not taken in UTC. A function literal shares its
// enclosing function's UTC variables.
func localYearChecks(body *ast.BlockStmt) []token.Pos {
	utc := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == len(a.Rhs) {
			for i, lhs := range a.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && isUTCCall(a.Rhs[i]) {
					utc[id.Name] = true
				}
			}
		}
		return true
	})
	var out []token.Pos
	ast.Inspect(body, func(n ast.Node) bool {
		b, ok := n.(*ast.BinaryExpr)
		if !ok || (b.Op != token.LSS && b.Op != token.GTR && b.Op != token.LEQ && b.Op != token.GEQ) {
			return true
		}
		for _, side := range []ast.Expr{b.X, b.Y} {
			call, ok := side.(*ast.CallExpr)
			if !ok || len(call.Args) != 0 {
				continue
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Year" {
				continue
			}
			if id, ok := sel.X.(*ast.Ident); (ok && utc[id.Name]) || isUTCCall(sel.X) {
				continue
			}
			out = append(out, sel.Sel.Pos())
		}
		return true
	})
	return out
}

func isUTCCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "UTC"
}

func receiverName(e ast.Expr) string {
	switch r := e.(type) {
	case *ast.StarExpr:
		return receiverName(r.X)
	case *ast.IndexExpr:
		return receiverName(r.X)
	case *ast.IndexListExpr:
		return receiverName(r.X)
	case *ast.Ident:
		return r.Name
	}
	return "?"
}

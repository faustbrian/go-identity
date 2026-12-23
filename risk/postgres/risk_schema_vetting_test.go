package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// Every kernel contributor this package defines must declare its global
// binding, and every declaration must be "none"; a new contributor fails here
// until it is reviewed. The registry names exactly the defined contributors.
func TestRiskContributorsDeclareNoGlobalBinding(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != "Descriptor" || fn.Type.Results == nil || len(fn.Type.Results.List) != 1 {
				continue
			}
			result, ok := fn.Type.Results.List[0].Type.(*ast.SelectorExpr)
			if !ok || result.Sel.Name != "ContributorDescriptor" {
				continue
			}
			recv := fn.Recv.List[0].Type
			if star, ok := recv.(*ast.StarExpr); ok {
				recv = star.X
			}
			if ident, ok := recv.(*ast.Ident); ok {
				found[ident.Name] = true
			}
		}
	}
	if len(found) == 0 {
		t.Fatal("no contributors found; the scan is broken")
	}
	for name := range found {
		if binding, ok := riskContributorGlobalBindings[name]; !ok || binding != "none" {
			t.Fatal("contributor does not declare that it binds no global authority", name)
		}
	}
	for name := range riskContributorGlobalBindings {
		if !found[name] {
			t.Fatal("registry names a contributor that no longer exists", name)
		}
	}
}

// The allowlist cannot itself admit a global binding.
func TestRiskSchemaAllowlistHasNoGlobalAuthorityType(t *testing.T) {
	for table, columns := range riskSchemaAllowlist {
		for column, typ := range columns {
			if typ == "identity.version" || strings.Contains(table, "global_authorit") {
				t.Fatal("allowlist admits a global-authority binding", table, column, typ)
			}
		}
	}
}

func TestGlobalCompromiseReconcilerRejectsInvalidConfiguration(t *testing.T) {
	if r, err := NewGlobalCompromiseReconciler(GlobalCompromiseReconcilerConfig{}); err == nil || r != nil {
		t.Fatal("zero reconciler configuration accepted")
	}
	var r *GlobalCompromiseReconciler
	if _, err := r.Reconcile(t.Context(), GlobalCompromiseCascade, kernel.RiskGlobalConsumerScope{}); err == nil {
		t.Fatal("nil reconciler reconciled")
	}
}

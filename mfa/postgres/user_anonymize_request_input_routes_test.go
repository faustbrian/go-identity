package mfapostgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// mfaKeyedInputPhases maps every phase that seals a keyed request input, found
// by its PrepareRequestKey method, to the routes it serves. A new phase or a
// new route escapes erasure only by failing this test first.
var mfaKeyedInputPhases = map[string][]string{
	"totpEnrollmentPhase":     {enrollmentOperation().OperationID},
	"totpURIPhase":            {uriOperation().OperationID, otpSendOperation().OperationID, otpConfirmationOperation().OperationID, factorUpdateOperation().OperationID},
	"factorUpdatePhase":       {factorUpdateOperation().OperationID, disableOperation().OperationID},
	"otpActivePhase":          {otpActiveOperation(false).OperationID, otpActiveOperation(true).OperationID},
	"securityKeyOptionsPhase": {securityKeyOptionsOperation().OperationID},
}

func TestMFAKeyedRequestInputRoutesAreErased(t *testing.T) {
	phases := keyedInputPhaseTypes(t)
	for _, name := range phases {
		if _, ok := mfaKeyedInputPhases[name]; !ok {
			t.Error("a phase seals keyed request input but its routes are not erased:", name)
		}
	}
	for name := range mfaKeyedInputPhases {
		if !slices.Contains(phases, name) {
			t.Error("an erased phase no longer seals keyed request input:", name)
		}
	}
	var routes []string
	for _, served := range mfaKeyedInputPhases {
		routes = append(routes, served...)
	}
	slices.Sort(routes)
	routes = slices.Compact(routes)
	erased := kernel.UserAnonymizeMFARequestInputRoutes()
	slices.Sort(erased)
	if !slices.Equal(routes, erased) {
		t.Fatal("keyed MFA routes and the kernel input eraser disagree", routes, erased)
	}
	for _, route := range routes {
		if !strings.Contains(userAnonymizeMFARequestInputRoutesSQL, "'"+route+"'") {
			t.Error("the page eraser and residual omit a keyed route:", route)
		}
	}
	if strings.Count(userAnonymizeMFARequestInputRoutesSQL, "'")/2 != len(routes) {
		t.Error("the page eraser lists a route no phase serves")
	}
}

// keyedInputPhaseTypes returns the receiver type of every non-test
// PrepareRequestKey method in this package.
func keyedInputPhaseTypes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var names []string
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != "PrepareRequestKey" || len(fn.Recv.List) != 1 {
				continue
			}
			names = append(names, strings.TrimPrefix(types.ExprString(fn.Recv.List[0].Type), "*"))
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

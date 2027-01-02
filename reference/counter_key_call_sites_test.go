package reference

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// counterKeyAdmitters names, for each Reference function that admits a
// counted MFA operation, the counterKeyOwners entries whose counters it
// charges. composePasswordTOTP serves the owners whose TOTP completion
// reuses the password TOTP configuration.
var counterKeyAdmitters = map[string][]string{
	"composeMFAOTPEnrollment": {"MFAOTPEnrollment"},
	"composePasswordOTP":      {"PasswordSignin.OTP"},
	"composeMagicLinkTOTP":    {"MagicLink.TOTP"},
	"composePasskeyTOTP":      {"Passkey.TOTP"},
	"composePasswordRecovery": {"PasswordSignin.Recovery"},
	"composePasswordTOTP":     {"PasswordSignin.TOTP", "Username.TOTP", "PhoneSignin.TOTP"},
	"composePhoneOTPTOTP":     {"PhoneOTPSignin.TOTP"},
	"composeSocialRecovery":   {"SocialOAuth.Signin.MFA.Recovery"},
	"composeSocialTOTP":       {"SocialOAuth.Signin.MFA.Completion"},
	"composeVerificationTOTP": {"PasswordSignup.VerificationTOTP"},
}

// counterKeySoleAdmitters admit an operation no other owner charges, so no
// key set can conflict with theirs.
var counterKeySoleAdmitters = map[string]string{
	"composePasswordTrustedDeviceUse": "identity.mfa.trusted-device-use",
}

// counterKeyUnreadAdmitter is a reviewed function whose Admit call takes an
// operation the scan cannot read where it is admitted. operationParam is the
// index of the parameter that carries the operation into that Admit call, so
// every caller's argument is read instead; -1 means no parameter does.
type counterKeyUnreadAdmitter struct {
	reason         string
	operationParam int
}

// counterKeyUnreadAdmitters are reviewed as admitting no counted MFA
// operation. Each must name no identity.mfa.* operation itself, and every
// call to one with an operation parameter must pass a readable operation
// outside identity.mfa.*.
var counterKeyUnreadAdmitters = map[string]counterKeyUnreadAdmitter{
	"organizationDeletionState.Delete":                    {"organization deletion plan admission; its arguments are a request and a network, not an operation", -1},
	"PasswordSigninCaptchaConfiguration.composeForAction": {"captcha policy admission of a password sign-in action", 2},
	"composePasswordSignupCaptcha":                        {"captcha policy admission of the password or username sign-up action it chooses from constants", -1},
	"localePreferenceHTTPNative.admit":                    {"locale preference rate admission of identity.i18n operations", 3},
}

// scannedFunction is one declared function or method body the scan reads.
type scannedFunction struct {
	name   string
	dir    string
	body   ast.Node
	params int
}

// mfaAdmitCallSites walks every non-test Go file in this directory and its
// subdirectories and returns, per enclosing function, the identity.mfa.*
// operations its Admit calls read. It fails closed on every form it cannot
// read: an Admit call whose operation is not a literal, a string constant of
// the same package, or a variable ranged over those, in a function not
// reviewed in counterKeyUnreadAdmitters; a reviewed function that names an
// identity.mfa.* operation, or a call to one whose operation argument is
// unreadable or in identity.mfa.*; an Admit method value not called
// directly; and an identity.mfa.* operation named in an admitting function
// that none of its Admit calls admits.
func mfaAdmitCallSites(t *testing.T) map[string][]string {
	t.Helper()
	fset := token.NewFileSet()
	consts := map[string]map[string]string{}
	var functions []scannedFunction
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" || path != "." && strings.HasPrefix(d.Name(), ".") {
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
		dir := filepath.Dir(path)
		dirConsts, ok := consts[dir]
		if !ok {
			dirConsts = map[string]string{}
			consts[dir] = dirConsts
		}
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Body == nil {
					continue
				}
				params := 0
				for _, field := range decl.Type.Params.List {
					params += max(len(field.Names), 1)
				}
				functions = append(functions, scannedFunction{name: functionKey(dir, decl), dir: dir, body: decl.Body, params: params})
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					value, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for k, id := range value.Names {
						if k >= len(value.Values) {
							continue
						}
						if decl.Tok != token.CONST {
							continue
						}
						if op, ok := stringLiteral(unwrapConversion(value.Values[k])); ok {
							dirConsts[id.Name] = op
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	arity := map[string]int{}
	for _, f := range functions {
		if _, ok := counterKeyUnreadAdmitters[f.name]; ok {
			arity[f.name] = f.params
		}
	}
	unread := map[string]bool{}
	sites := map[string][]string{}
	for _, f := range functions {
		scanFunction(t, fset, f, consts[f.dir], arity, sites, unread)
	}
	for name := range counterKeyUnreadAdmitters {
		if !unread[name] {
			t.Errorf("%s no longer has an Admit call the scan cannot read", name)
		}
	}
	return sites
}

// scanFunction reads one function body for mfaAdmitCallSites.
func scanFunction(t *testing.T, fset *token.FileSet, f scannedFunction, consts map[string]string, arity map[string]int, sites map[string][]string, unread map[string]bool) {
	t.Helper()
	ranged := rangedOperations(f.body, consts)
	read := map[ast.Expr]bool{}
	called := map[*ast.SelectorExpr]bool{}
	admits, unreadable := false, false
	exempt, isExempt := counterKeyUnreadAdmitters[f.name]
	ast.Inspect(f.body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		checkUnreadAdmitterCall(t, fset, f.name, call, consts, arity)
		admit, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || admit.Sel.Name != "Admit" {
			return true
		}
		called[admit] = true
		admits = true
		found := false
		for _, arg := range call.Args {
			ops, exprs, ok := admittedOperations(arg, ranged, consts)
			if !ok {
				continue
			}
			found = true
			for _, e := range exprs {
				read[e] = true
			}
			for _, op := range ops {
				if strings.HasPrefix(op, "identity.mfa.") {
					sites[f.name] = append(sites[f.name], op)
				}
			}
		}
		if !found {
			unreadable = true
			unread[f.name] = true
			if !isExempt {
				t.Errorf("%s: %s admits an operation the scan cannot read", fset.Position(call.Pos()), f.name)
			}
		}
		return true
	})
	if isExempt && exempt.operationParam >= f.params {
		t.Errorf("%s has no parameter %d to carry its operation", f.name, exempt.operationParam)
	}
	ast.Inspect(f.body, func(n ast.Node) bool {
		var op string
		switch e := n.(type) {
		case *ast.SelectorExpr:
			if e.Sel.Name == "Admit" && !called[e] {
				t.Errorf("%s: %s uses Admit as a value the scan cannot follow", fset.Position(e.Pos()), f.name)
			}
			return true
		case *ast.BasicLit:
			op, _ = stringLiteral(e)
		case *ast.Ident:
			op = consts[e.Name]
		default:
			return true
		}
		if !strings.HasPrefix(op, "identity.mfa.") {
			return true
		}
		e := n.(ast.Expr)
		switch {
		case isExempt || unreadable:
			t.Errorf("%s: %s has an unread Admit and names %s", fset.Position(e.Pos()), f.name, op)
		case admits && !read[e] && !slices.Contains(sites[f.name], op):
			t.Errorf("%s: %s names %s outside any Admit call it reads", fset.Position(e.Pos()), f.name, op)
		}
		return true
	})
}

// checkUnreadAdmitterCall reads the operation argument of a call to a
// reviewed unread admitter: it must be readable and outside identity.mfa.*.
// A call matches by name, by method or plain call form, and by argument
// count, so a same-named method of another arity or a local function value
// is not read as one. A same-named method of equal arity on another type is
// read as one, which can only fail, never pass, a call.
func checkUnreadAdmitterCall(t *testing.T, fset *token.FileSet, caller string, call *ast.CallExpr, consts map[string]string, arity map[string]int) {
	t.Helper()
	var called string
	method := false
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		called, method = fun.Sel.Name, true
	case *ast.Ident:
		called = fun.Name
	default:
		return
	}
	for name, exempt := range counterKeyUnreadAdmitters {
		dot := strings.LastIndex(name, ".")
		if exempt.operationParam < 0 || name[dot+1:] != called || (dot >= 0) != method || len(call.Args) != arity[name] {
			continue
		}
		ops, _, ok := admittedOperations(call.Args[exempt.operationParam], nil, consts)
		if !ok {
			t.Errorf("%s: %s passes %s an operation the scan cannot read", fset.Position(call.Pos()), caller, name)
			continue
		}
		for _, op := range ops {
			if strings.HasPrefix(op, "identity.mfa.") {
				t.Errorf("%s: %s passes %s to the reviewed non-MFA admitter %s", fset.Position(call.Pos()), caller, op, name)
			}
		}
	}
}

// functionKey names a function by its subdirectory, receiver type and name.
func functionKey(dir string, fn *ast.FuncDecl) string {
	name := fn.Name.Name
	if fn.Recv != nil && len(fn.Recv.List) == 1 {
		recv := fn.Recv.List[0].Type
		if star, ok := recv.(*ast.StarExpr); ok {
			recv = star.X
		}
		if index, ok := recv.(*ast.IndexExpr); ok {
			recv = index.X
		}
		if id, ok := recv.(*ast.Ident); ok {
			name = id.Name + "." + name
		}
	}
	return qualify(dir, name)
}

func qualify(dir, name string) string {
	if dir == "." {
		return name
	}
	return filepath.ToSlash(dir) + "/" + name
}

// rangedOperations maps each range value variable in body that ranges over a
// composite literal of readable operations to those operations' expressions.
func rangedOperations(body ast.Node, consts map[string]string) map[string][]ast.Expr {
	ranged := map[string][]ast.Expr{}
	ast.Inspect(body, func(n ast.Node) bool {
		r, ok := n.(*ast.RangeStmt)
		if !ok {
			return true
		}
		value, ok := r.Value.(*ast.Ident)
		list, isList := r.X.(*ast.CompositeLit)
		if !ok || !isList {
			return true
		}
		var exprs []ast.Expr
		for _, elt := range list.Elts {
			if _, ok := readableOperation(elt, consts); !ok {
				return true
			}
			exprs = append(exprs, elt)
		}
		ranged[value.Name] = exprs
		return true
	})
	return ranged
}

// admittedOperations reads one Admit argument as operations: a readable
// operation, or a variable ranged over readable operations. It returns the
// expressions it read.
func admittedOperations(arg ast.Expr, ranged map[string][]ast.Expr, consts map[string]string) ([]string, []ast.Expr, bool) {
	inner := unwrapConversion(arg)
	if op, ok := readableOperation(inner, consts); ok {
		return []string{op}, []ast.Expr{inner}, true
	}
	id, ok := inner.(*ast.Ident)
	if !ok || len(ranged[id.Name]) == 0 {
		return nil, nil, false
	}
	var ops []string
	for _, e := range ranged[id.Name] {
		op, _ := readableOperation(e, consts)
		ops = append(ops, op)
	}
	return ops, ranged[id.Name], true
}

// readableOperation reads a string literal or a string constant of the same
// package, optionally inside a risk.Action or string conversion.
func readableOperation(e ast.Expr, consts map[string]string) (string, bool) {
	e = unwrapConversion(e)
	if op, ok := stringLiteral(e); ok {
		return op, true
	}
	if id, ok := e.(*ast.Ident); ok {
		op, ok := consts[id.Name]
		return op, ok
	}
	return "", false
}

// unwrapConversion removes a risk.Action(...) or string(...) conversion, the
// only conversions operations take; any other call stays unreadable.
func unwrapConversion(e ast.Expr) ast.Expr {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return e
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		if fun.Name == "string" {
			return call.Args[0]
		}
	case *ast.SelectorExpr:
		if pkg, ok := fun.X.(*ast.Ident); ok && pkg.Name == "risk" && fun.Sel.Name == "Action" {
			return call.Args[0]
		}
	}
	return e
}

func stringLiteral(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

// Every Reference call site that admits a counted MFA operation is read from
// source, not from a list kept beside counterKeyOwners. Each must charge only
// owners that requireConsistentCounterKeys compares for that operation, or
// be the only admitter of an operation no owner shares.
func TestCounterKeyOwnersCoverEveryMFAAdmitCallSite(t *testing.T) {
	var all StoreConfiguration
	for _, set := range counterKeyOwnerFields() {
		set(&all, riskpg.Config{CommandCounters: &risk.CommandCounterPolicyConfig{}})
	}
	operations := map[string][]string{}
	for _, o := range counterKeyOwners(all) {
		operations[o.name] = o.operations
	}
	sites := mfaAdmitCallSites(t)
	if len(sites) == 0 {
		t.Fatal("no identity.mfa.* admission found in Reference source")
	}
	admitters := map[string][]string{}
	for fn, ops := range sites {
		for _, op := range ops {
			admitters[op] = append(admitters[op], fn)
		}
		if sole, ok := counterKeySoleAdmitters[fn]; ok {
			for _, op := range ops {
				if op != sole {
					t.Errorf("%s admits %s beside its sole operation %s", fn, op, sole)
				}
			}
			continue
		}
		owners, ok := counterKeyAdmitters[fn]
		if !ok {
			t.Errorf("%s admits %v but charges no owner requireConsistentCounterKeys compares", fn, ops)
			continue
		}
		for _, owner := range owners {
			got, ok := operations[owner]
			if !ok {
				t.Errorf("%s charges %s, which counterKeyOwners does not list", fn, owner)
				continue
			}
			for _, op := range ops {
				if !slices.Contains(got, op) {
					t.Errorf("%s charges %s for %s, but counterKeyOwners does not list that operation for it", fn, owner, op)
				}
			}
		}
	}
	for fn, op := range counterKeySoleAdmitters {
		if len(admitters[op]) != 1 || admitters[op][0] != fn {
			t.Errorf("%s is not the sole admitter of %s: %v", fn, op, admitters[op])
		}
		for name, ops := range operations {
			if slices.Contains(ops, op) {
				t.Errorf("%s is listed as sole but owner %s also charges %s", fn, name, op)
			}
		}
	}
	for fn := range counterKeyAdmitters {
		if _, ok := sites[fn]; !ok {
			t.Errorf("%s no longer admits an identity.mfa.* operation", fn)
		}
	}
}

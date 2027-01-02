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

// counterKeyUnreadAdmitters are the functions whose Admit call takes an
// operation the scan cannot read from source. Each is reviewed as admitting
// no counted MFA operation and must contain no identity.mfa.* literal.
var counterKeyUnreadAdmitters = map[string]string{
	"organizationDeletionState.Delete":                    "organization deletion plan admission; its arguments are a request and a network, not an operation",
	"PasswordSigninCaptchaConfiguration.composeForAction": "captcha policy admission of a password sign-in action",
	"composePasswordSignupCaptcha":                        "captcha policy admission of the password sign-up action",
	"localePreferenceHTTPNative.admit":                    "locale preference rate admission of identity.i18n operations",
}

// mfaAdmitCallSites walks every non-test Go file in this directory and its
// subdirectories and returns, per enclosing function, the identity.mfa.*
// operations its Admit calls read. It fails closed on every form it cannot
// read: an Admit call whose operation is not a literal or a variable ranged
// over literals, in a function not reviewed in counterKeyUnreadAdmitters; an
// Admit method value not called directly; and an identity.mfa.* literal in
// an admitting function naming an operation none of its Admit calls read.
func mfaAdmitCallSites(t *testing.T) map[string][]string {
	t.Helper()
	sites := map[string][]string{}
	unread := map[string]bool{}
	fset := token.NewFileSet()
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
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := functionKey(filepath.Dir(path), fn)
			ranged := rangedOperationLiterals(fn.Body)
			read := map[*ast.BasicLit]bool{}
			admits, unreadable := false, false
			called := map[*ast.SelectorExpr]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				admit, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || admit.Sel.Name != "Admit" {
					return true
				}
				called[admit] = true
				admits = true
				found := false
				for _, arg := range call.Args {
					ops, lits, ok := admittedOperations(arg, ranged)
					if !ok {
						continue
					}
					found = true
					for _, lit := range lits {
						read[lit] = true
					}
					for _, operation := range ops {
						if strings.HasPrefix(operation, "identity.mfa.") {
							sites[name] = append(sites[name], operation)
						}
					}
				}
				if !found {
					unreadable = true
					unread[name] = true
					if _, ok := counterKeyUnreadAdmitters[name]; !ok {
						t.Errorf("%s: %s admits an operation the scan cannot read", fset.Position(call.Pos()), name)
					}
				}
				return true
			})
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch e := n.(type) {
				case *ast.SelectorExpr:
					if e.Sel.Name == "Admit" && !called[e] {
						t.Errorf("%s: %s uses Admit as a value the scan cannot follow", fset.Position(e.Pos()), name)
					}
				case *ast.BasicLit:
					op, ok := stringLiteral(e)
					if !ok || !strings.HasPrefix(op, "identity.mfa.") {
						return true
					}
					if unreadable {
						t.Errorf("%s: %s has an unread Admit and names %s", fset.Position(e.Pos()), name, op)
					} else if admits && !read[e] && !slices.Contains(sites[name], op) {
						t.Errorf("%s: %s names %s outside any Admit call it reads", fset.Position(e.Pos()), name, op)
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name := range counterKeyUnreadAdmitters {
		if !unread[name] {
			t.Errorf("%s no longer has an Admit call the scan cannot read", name)
		}
	}
	return sites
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
	if dir != "." {
		name = filepath.ToSlash(dir) + "/" + name
	}
	return name
}

// rangedOperationLiterals maps each range value variable in body that ranges
// over a composite literal of string literals to those strings.
func rangedOperationLiterals(body *ast.BlockStmt) map[string][]*ast.BasicLit {
	ranged := map[string][]*ast.BasicLit{}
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
		var lits []*ast.BasicLit
		for _, elt := range list.Elts {
			lit, ok := elt.(*ast.BasicLit)
			if _, isString := stringLiteral(elt); !ok || !isString {
				return true
			}
			lits = append(lits, lit)
		}
		ranged[value.Name] = lits
		return true
	})
	return ranged
}

// admittedOperations reads one Admit argument as operations: a string
// literal or a variable ranged over string literals, either optionally
// wrapped in a one-argument conversion such as risk.Action(...). It returns
// the literal nodes it read.
func admittedOperations(arg ast.Expr, ranged map[string][]*ast.BasicLit) ([]string, []*ast.BasicLit, bool) {
	if conv, ok := arg.(*ast.CallExpr); ok && len(conv.Args) == 1 {
		arg = conv.Args[0]
	}
	var lits []*ast.BasicLit
	if lit, ok := arg.(*ast.BasicLit); ok {
		lits = []*ast.BasicLit{lit}
	} else if id, ok := arg.(*ast.Ident); ok {
		lits = ranged[id.Name]
	}
	if len(lits) == 0 {
		return nil, nil, false
	}
	ops := make([]string, 0, len(lits))
	for _, lit := range lits {
		op, ok := stringLiteral(lit)
		if !ok {
			return nil, nil, false
		}
		ops = append(ops, op)
	}
	return ops, lits, true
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

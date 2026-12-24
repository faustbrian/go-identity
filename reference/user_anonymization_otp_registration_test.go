package reference

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// otpEntryTypes classifies every otp/postgres type a feature field holds:
// true for an owner that reserves challenges for consuming, false otherwise.
// A new type fails the guard until it is classified here.
var otpEntryTypes = map[string]bool{
	"SigninService":            true,
	"PhoneSigninService":       true,
	"PhoneSignupVerifyService": true,
	"EmailVerificationService": true,
	"EmailChangeService":       true,
	"FirstPasswordIssuer":      true,
	"PhonePasswordResetIssuer": true,
	"EmailPasswordResetIssuer": true,
	"MFAEnrollmentIssuer":      true,
	"MFAActiveIssuer":          true,

	"SendService":                       false,
	"EmailPasswordResetIssuerConfig":    false,
	"PhoneSignupSendService":            false,
	"CheckService":                      false,
	"AnonymizedOTPCompletion":           false,
	"UserAnonymizeOTPConsumerRecoverer": false,
}

// otpEntries maps the field path to each otp/postgres type a field type
// reaches through go-identity structs, stopping at the first otp/postgres
// type on each path.
func otpEntries(t reflect.Type, path string, seen map[reflect.Type]bool, out map[string]string) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map || t.Kind() == reflect.Chan {
		t = t.Elem()
	}
	if strings.HasSuffix(t.PkgPath(), "/go-identity/otp/postgres") {
		out[path] = t.Name()
		return
	}
	// seen holds only the current path's ancestors, so a struct type repeated
	// in sibling fields is walked on each path while recursion still ends.
	if seen[t] {
		return
	}
	if t.Kind() == reflect.Struct && strings.HasPrefix(t.PkgPath(), "github.com/faustbrian/go-identity") {
		seen[t] = true
		for i := range t.NumField() {
			otpEntries(t.Field(i).Type, path+"."+t.Field(i).Name, seen, out)
		}
		delete(seen, t)
	}
}

// registeredOTPConsumers reads the owner names features.go registers.
func registeredOTPConsumers(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "features.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "registerOTPConsumer" || len(call.Args) != 3 {
			return true
		}
		literal, ok := call.Args[0].(*ast.BasicLit)
		if !ok || literal.Kind != token.STRING {
			t.Fatal("registerOTPConsumer needs a literal owner name")
		}
		name, err := strconv.Unquote(literal.Value)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
		return true
	})
	return names
}

// Every OTP consuming owner a feature field holds must be registered at its
// own path or an enclosing one, so
// forgetting registerOTPConsumer fails here rather than leaving a consume the
// anonymization worker can never recover.
func TestEveryOTPConsumingFeatureFieldRegisters(t *testing.T) {
	registered := registeredOTPConsumers(t)
	fields := reflect.TypeFor[featureState]()
	for _, name := range registered {
		field := strings.SplitN(name, ".", 2)[0]
		if _, ok := fields.FieldByName(field); !ok {
			t.Fatal("a registered OTP consumer names no feature field", name)
		}
	}
	for i := range fields.NumField() {
		field := fields.Field(i)
		if field.Name == "otpConsumers" || field.Name == "userAnonymizationOTP" {
			continue
		}
		entries := map[string]string{}
		otpEntries(field.Type, field.Name, map[reflect.Type]bool{}, entries)
		for path, entry := range entries {
			consuming, known := otpEntryTypes[entry]
			if !known {
				t.Fatal("classify this otp/postgres type as consuming or not", path, entry)
			}
			// A registration covers the consuming owner at its own path or at
			// an enclosing owner state, such as one MFA OTP enrollment state
			// holding both of its issuers.
			if consuming && !slices.ContainsFunc(registered, func(name string) bool {
				return path == name || strings.HasPrefix(path, name+".")
			}) {
				t.Fatal("an OTP consuming feature owner is not registered with registerOTPConsumer", path, entry)
			}
		}
	}
}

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

// otpEntries lists the otp/postgres types a field type reaches through
// go-identity structs, stopping at the first otp/postgres type on each path.
func otpEntries(t reflect.Type, seen map[reflect.Type]bool, out map[string]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map || t.Kind() == reflect.Chan {
		t = t.Elem()
	}
	if seen[t] {
		return
	}
	seen[t] = true
	if strings.HasSuffix(t.PkgPath(), "/go-identity/otp/postgres") {
		out[t.Name()] = true
		return
	}
	if t.Kind() == reflect.Struct && strings.HasPrefix(t.PkgPath(), "github.com/faustbrian/go-identity") {
		for i := range t.NumField() {
			otpEntries(t.Field(i).Type, seen, out)
		}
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

// Every feature field holding an OTP consuming owner must register it, so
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
		entries := map[string]bool{}
		otpEntries(field.Type, map[reflect.Type]bool{}, entries)
		consuming := false
		for entry := range entries {
			kind, known := otpEntryTypes[entry]
			if !known {
				t.Fatal("classify this otp/postgres type as consuming or not", field.Name, entry)
			}
			consuming = consuming || kind
		}
		if consuming && !slices.ContainsFunc(registered, func(name string) bool {
			return name == field.Name || strings.HasPrefix(name, field.Name+".")
		}) {
			t.Fatal("an OTP consuming feature field is not registered with registerOTPConsumer", field.Name, entries)
		}
	}
}

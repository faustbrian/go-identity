package reference

import (
	"reflect"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/username"
)

// Operations OperationHooksConfiguration can select.
const (
	PasswordSignupHookOperation = "identity.password.signup"
	EmailOTPSendHookOperation   = "identity.otp.send"
)

// OperationHooksConfiguration runs one identity.HookRunner on the selected
// operations' prepared-request path (kernel CoordinatorConfig.Hooks): Before
// after request-key admission and before any durable write, After once on the
// returned outcome. Operations is a non-empty set of
// PasswordSignupHookOperation and EmailOTPSendHookOperation, each of which
// needs its owner (PasswordSignup, OTP) configured. The graph hands the
// runner only to the signup and email OTP send services, which apply it to
// their own coordinators; set hooks here, never on a Coordinator
// configuration other owners derive from. Over HTTP a rejection is 403
// {"error":"rejected"} and a hook failure 503.
type OperationHooksConfiguration struct {
	Runner     *identity.HookRunner
	Operations []string
}

func (h *OperationHooksConfiguration) selects(operation string) bool {
	return h != nil && slices.Contains(h.Operations, operation)
}

func (h *OperationHooksConfiguration) validate(c StoreConfiguration) error {
	invalid := identity.InvalidInputError{Field: "reference_operation_hooks"}
	probe := c
	probe.OperationHooks = nil
	if presetHooks(reflect.ValueOf(probe), map[uintptr]bool{}) {
		return invalid
	}
	if h == nil {
		return nil
	}
	if h.Runner == nil || len(h.Operations) == 0 || len(h.Operations) > 2 {
		return invalid
	}
	for i, op := range h.Operations {
		if slices.Contains(h.Operations[:i], op) {
			return invalid
		}
		switch op {
		case PasswordSignupHookOperation:
			if c.PasswordSignup == nil {
				return invalid
			}
		case EmailOTPSendHookOperation:
			if c.OTP == nil {
				return invalid
			}
		default:
			return invalid
		}
	}
	return nil
}

func hooked(c kernel.CoordinatorConfig) bool {
	return c.Hooks != nil || len(c.HookOperations) != 0
}

var (
	hookRunnerType  = reflect.TypeFor[*identity.HookRunner]()
	coordinatorType = reflect.TypeFor[kernel.CoordinatorConfig]()
)

// presetHooks reports any hook runner or kernel hook selection set anywhere in
// the configuration outside OperationHooks: every Reference-owned coordinator
// and service configuration must leave them empty. It walks exported struct
// fields, pointers, slices and arrays; it does not walk maps or interface
// values, and no configuration holds a coordinator or runner there today.
func presetHooks(v reflect.Value, seen map[uintptr]bool) bool {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return false
		}
		if v.Type() == hookRunnerType {
			return true
		}
		if seen[v.Pointer()] {
			return false
		}
		seen[v.Pointer()] = true
		return presetHooks(v.Elem(), seen)
	case reflect.Struct:
		if v.Type() == coordinatorType && hooked(v.Interface().(kernel.CoordinatorConfig)) {
			return true
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() && presetHooks(v.Field(i), seen) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if presetHooks(v.Index(i), seen) {
				return true
			}
		}
	case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.String,
		reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.UnsafePointer:
		// Scalars, maps, interfaces, funcs and channels are not walked.
	}
	return false
}

// signupRunner hands the runner to the password signup service only: a
// username profile runs identity.username.signup, which no hook selects.
func (h *OperationHooksConfiguration) signupRunner(u *username.Policy) *identity.HookRunner {
	if u != nil {
		return nil
	}
	return h.runnerFor(PasswordSignupHookOperation)
}

// runnerFor returns the runner when operation is selected, for the one owner
// that executes it (SignupConfig.Hooks, SendConfig.Hooks).
func (h *OperationHooksConfiguration) runnerFor(operation string) *identity.HookRunner {
	if h.selects(operation) {
		return h.Runner
	}
	return nil
}

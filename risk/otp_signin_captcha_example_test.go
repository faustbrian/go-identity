package risk_test

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func ExamplePolicy_WithOTPSigninCaptcha() {
	selected, err := examplePolicy().WithOTPSigninCaptcha()
	if err != nil {
		panic("invalid selected policy")
	}
	// Unavailable source boundaries illustrate rejection, not live adapters.
	sources := make([]risk.Source, 0, 2)
	for _, name := range []string{"status", "captcha"} {
		sources = append(sources, risk.Source{Name: name, Timeout: time.Second, Read: func(_ context.Context, scope risk.Context) (risk.Signal, error) {
			return risk.Signal{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Name: name, State: risk.SignalUnavailable, Trust: risk.ServerVerified}, nil
		}})
	}
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: selected, Clock: time.Now, Timeout: time.Second, Sources: sources})
	if err != nil {
		panic("invalid evaluator")
	}
	// Ordinary evaluation cannot supply the selected one-use proof. The native
	// owner must call EvaluateOTPSigninWithCaptcha with its authenticated flow
	// and scoped-use reader, then atomically consume OTP and CAPTCHA custody.
	result, err := evaluator.Evaluate(context.Background(), risk.EvaluateRequest{Context: risk.Context{Tenant: "tenant", Operation: "identity.otp.signin", Attempt: "attempt"}, Phase: risk.NonIssuing})
	if err != nil {
		panic("invalid evaluation")
	}
	fmt.Println(result.Decision.Action)
	// Output: deny
}

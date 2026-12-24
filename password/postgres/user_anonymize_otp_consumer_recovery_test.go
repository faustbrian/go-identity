package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Uncomposed recoverers name no operation and refuse recovery.
func TestPasswordOTPConsumerRecoverersRefuseWithoutComposition(t *testing.T) {
	for name, r := range map[string]interface {
		UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation
	}{
		"nil first password":   (*KeyedFirstPasswordService)(nil),
		"empty first password": &KeyedFirstPasswordService{},
	} {
		if ops := r.UserAnonymizeOTPConsumerOperations(); len(ops) != 0 {
			t.Fatal("an uncomposed recoverer named operations", name, ops)
		}
	}
	var invalid identity.InvalidInputError
	//glippy:ignore nil-flow -- this test proves an uncomposed recoverer refuses before touching the transaction.
	if _, err := (*KeyedFirstPasswordService)(nil).RecoverUserAnonymizeOTPConsumer(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, "", kernel.UserAnonymizeConsumerSelection{}, nil); !errors.As(err, &invalid) {
		t.Fatal("an uncomposed first password recoverer ran recovery", err)
	}
}

// A composed keyed first password service names exactly the OTP-confirmed
// first set it recovers.
func TestKeyedFirstPasswordNamesItsOTPConsumerOperation(t *testing.T) {
	s := &KeyedFirstPasswordService{native: &FirstPasswordService{read: func() *firstPasswordService { return &firstPasswordService{} }}, config: func() KeyedFirstPasswordConfig { return KeyedFirstPasswordConfig{} }}
	if ops := s.UserAnonymizeOTPConsumerOperations(); len(ops) != 1 || ops[0] != kernel.FirstPasswordRegistration().Operation {
		t.Fatal("the keyed first password recoverer did not name its operation", ops)
	}
}

// The OAuth first password owner is not an OTP consumer: its plan shape
// refuses an OTP attempt that an otherwise identical plan carries.
func TestOAuthFirstPasswordPlanCarriesNoOTP(t *testing.T) {
	feature := kernel.OAuthFirstPasswordRegistration()
	var counters kernel.CommandCounterPlan
	plan := kernel.CommandPlan{Feature: &feature, SubjectType: "credential", CommandCounters: &counters,
		Lifecycle: &kernel.LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1},
		Audits:    []kernel.AuditPlan{{EventType: "identity.password.set", Required: true, RequiredRecordCount: 1, RetentionClass: "protected"}}}
	if !oauthFirstPasswordPlanShape(plan, counters) {
		t.Fatal("the OTP-free control plan failed the shape check")
	}
	plan.OTP = &kernel.OTPAttemptPlan{Mode: kernel.OTPConsume}
	if oauthFirstPasswordPlanShape(plan, counters) {
		t.Fatal("an OAuth first password plan accepted an OTP attempt")
	}
}

package reference

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func otpCompletionTestConfig(t *testing.T) (StoreConfiguration, ReferenceDependencies) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	c := StoreConfiguration{
		OTP: &OTPSendConfiguration{Timeout: 3 * time.Second, Store: otppg.ContributorConfig{Schema: "otp_store", LockoutKey: [32]byte{0x61}}},
		UserAnonymization: &UserAnonymizationConfiguration{RetentionPolicyVersion: 1,
			ConsumerContracts: map[string]kernel.StatusConsumerContract{"identity/otp": {Version: 1, Fingerprint: [32]byte{9}}},
			OTPCompletion:     &UserAnonymizationOTPCompletionConfig{CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: key}}},
	}
	return c, ReferenceDependencies{PostgreSQL: lazyOTPCompletionPool(t)}
}

// lazyOTPCompletionPool is a typed pool that never dials, so composition of
// the completion and its owner application runs without database I/O.
func lazyOTPCompletionPool(t *testing.T) *database.Pool {
	t.Helper()
	pool, err := database.Connect(context.Background(), database.Config{
		DSN: "postgres://synthetic@127.0.0.1:1/synthetic?sslmode=disable", StartupPolicy: database.StartupLazy, MaxConns: 1,
		Configure: func(c *database.PoolConfig) error {
			c.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("synthetic fixture forbids database I/O")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal("construct lazy typed pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Shutdown(ctx); err != nil {
			t.Error("close fixture-owned lazy pool", err)
		}
	})
	return pool
}

// Startup refuses the OTP consumer while any registered OTP consuming owner
// has no recoverer, naming that owner; a future owner that registers without
// one, like the dummy, fails closed by default.
func TestUserAnonymizationOTPRefusesUncoveredConsumingOwners(t *testing.T) {
	c, d := otpCompletionTestConfig(t)
	signup := fakeOTPRecoverer{operations: []identity.FeatureOperation{kernel.PhoneSignupVerifyRegistration().Operation}}
	for _, owner := range []string{"phone", "mfaOTPEnrollment", "email.otpChange", "phoneChange", "emailOTPReset", "phonePasswordReset", "dummyFutureOwner"} {
		f := &featureState{}
		f.registerOTPConsumer("phoneSignup.verify", true, signup)
		f.registerOTPConsumer(owner, true, nil)
		state, err := composeUserAnonymizationOTP(c, d, f)
		var invalid identity.InvalidInputError
		if state != nil || !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_otp_recoverer_"+owner {
			t.Fatal("an uncovered OTP consuming owner was composed", owner, err)
		}
	}
	f := &featureState{}
	f.registerOTPConsumer("absent", false, nil)
	f.registerOTPConsumer("phoneSignup.verify", true, signup)
	state, err := composeUserAnonymizationOTP(c, d, f)
	if err != nil || state == nil || len(state.routes) != 1 || len(f.otpConsumers) != 1 {
		t.Fatal("registered recoverable owners did not compose, or an uncomposed owner registered", err)
	}
}

// Without the selection, without the otp contract or without OTP, nothing or
// a refusal is composed; a graph with no consuming owner composes empty routes.
func TestUserAnonymizationOTPComposition(t *testing.T) {
	c, d := otpCompletionTestConfig(t)
	unselected := c
	none := *c.UserAnonymization
	none.OTPCompletion = nil
	unselected.UserAnonymization = &none
	if state, err := composeUserAnonymizationOTP(unselected, d, &featureState{}); state != nil || err != nil {
		t.Fatal("an unselected OTP consumer was composed", err)
	}
	noOTP := c
	noOTP.OTP = nil
	if _, err := composeUserAnonymizationOTP(noOTP, d, &featureState{}); err == nil {
		t.Fatal("the OTP consumer composed without OTP")
	}
	noContract := c
	contracts := *c.UserAnonymization
	contracts.ConsumerContracts = map[string]kernel.StatusConsumerContract{}
	noContract.UserAnonymization = &contracts
	if _, err := composeUserAnonymizationOTP(noContract, d, &featureState{}); err == nil {
		t.Fatal("the OTP consumer composed without its contract")
	}
	state, err := composeUserAnonymizationOTP(c, d, &featureState{})
	if err != nil || state == nil || len(state.routes) != 0 || state.selection.ID != "identity/otp" {
		t.Fatal("an OTP graph without consuming owners did not compose", err)
	}
}

type fakeOTPRecoverer struct{ operations []identity.FeatureOperation }

func (r fakeOTPRecoverer) UserAnonymizeOTPConsumerOperations() []identity.FeatureOperation {
	return r.operations
}

func (fakeOTPRecoverer) RecoverUserAnonymizeOTPConsumer(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, identity.CommandID, kernel.UserAnonymizeConsumerSelection, kernel.UserAnonymizeOTPConsumerOwner) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
	return kernel.UserAnonymizeOTPConsumerRecoveryResult{}, nil
}

// Routes key on the retained identity, not the operation ID: a pending phone
// enrollment confirmation never reaches the signup verification recoverer,
// two operations that differ only by schema get distinct routes, and one
// operation named by two recoverers is refused.
func TestUserAnonymizationOTPRoutesByRetainedIdentity(t *testing.T) {
	signup := kernel.PhoneSignupVerifyRegistration().Operation
	enrollment := identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.verify", SchemaID: "identity.phone.verify.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	routes, err := userAnonymizationOTPRoutes([]otppg.UserAnonymizeOTPConsumerRecoverer{fakeOTPRecoverer{operations: []identity.FeatureOperation{signup}}})
	if err != nil || len(routes) != 1 {
		t.Fatal("the signup verification route was not composed", err)
	}
	if _, ok := routes[otppg.UserAnonymizeOTPConsumerRouteOf(enrollment)]; ok {
		t.Fatal("a phone enrollment confirmation routed to signup verification")
	}
	if _, ok := routes[otppg.UserAnonymizeOTPConsumerRouteOf(signup)]; !ok {
		t.Fatal("signup verification lost its route")
	}
	confirm := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-verify", SchemaID: "mfa-otp-enrollment-confirm", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	stepUp := confirm
	stepUp.SchemaID = "mfa-otp-step-up"
	pair, err := userAnonymizationOTPRoutes([]otppg.UserAnonymizeOTPConsumerRecoverer{fakeOTPRecoverer{operations: []identity.FeatureOperation{confirm}}, fakeOTPRecoverer{operations: []identity.FeatureOperation{stepUp}}})
	if err != nil || len(pair) != 2 {
		t.Fatal("two operations that differ only by schema were not composed as distinct routes", err)
	}
	if pair[otppg.UserAnonymizeOTPConsumerRouteOf(confirm)] == nil || pair[otppg.UserAnonymizeOTPConsumerRouteOf(stepUp)] == nil {
		t.Fatal("a schema-only route lost its recoverer")
	}
	for name, recoverers := range map[string][]otppg.UserAnonymizeOTPConsumerRecoverer{
		"same operation": {fakeOTPRecoverer{operations: []identity.FeatureOperation{signup}}, fakeOTPRecoverer{operations: []identity.FeatureOperation{signup}}},
	} {
		var invalid identity.InvalidInputError
		if _, err := userAnonymizationOTPRoutes(recoverers); !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_otp_route_collision" {
			t.Fatal("an inseparable route collision was composed", name, err)
		}
	}
	var invalid identity.InvalidInputError
	if _, err := userAnonymizationOTPRoutes([]otppg.UserAnonymizeOTPConsumerRecoverer{fakeOTPRecoverer{}}); !errors.As(err, &invalid) {
		t.Fatal("a recoverer naming no operation was composed", err)
	}
}

// The first set and secondary OTP login recoverers name their operations and
// compose distinct routes; a first password owner composed without its keyed
// service registers without a recoverer and refuses the worker.
func TestUserAnonymizationOTPRoutesFirstSetAndOTPLogin(t *testing.T) {
	c, d := otpCompletionTestConfig(t)
	login := &PasswordOTPLoginCompletionService{state: func() *passwordOTPCompletionState { return &passwordOTPCompletionState{} }}
	if ops := login.UserAnonymizeOTPConsumerOperations(); len(ops) != 1 || ops[0] != passwordOTPCompletionOperation() {
		t.Fatal("the secondary OTP login recoverer did not name its operation", ops)
	}
	firstSet := fakeOTPRecoverer{operations: []identity.FeatureOperation{kernel.FirstPasswordRegistration().Operation}}
	f := &featureState{}
	f.registerOTPConsumer("firstPassword", true, firstSet)
	f.registerOTPConsumer("passwordOTP", true, login)
	state, err := composeUserAnonymizationOTP(c, d, f)
	if err != nil || state == nil || len(state.routes) != 2 {
		t.Fatal("the first set and OTP login recoverers did not compose", err)
	}
	for _, op := range []identity.FeatureOperation{kernel.FirstPasswordRegistration().Operation, passwordOTPCompletionOperation()} {
		if _, ok := state.routes[otppg.UserAnonymizeOTPConsumerRouteOf(op)]; !ok {
			t.Fatal("a recoverer lost its route", op.OperationID)
		}
	}
	native := &featureState{}
	native.registerOTPConsumer("firstPassword", true, nil)
	var invalid identity.InvalidInputError
	if _, err := composeUserAnonymizationOTP(c, d, native); !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_otp_recoverer_firstPassword" {
		t.Fatal("a native-only first password owner did not refuse the worker", err)
	}
}

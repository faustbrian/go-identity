package postgres

import (
	"bytes"
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Kernel codec/registration fixture only. It models the terminal receipt
// authored by reserveCommandCounters, not an exercised native denial producer.
func mfaOTPNonissuedInputFixture(t *testing.T) (*Coordinator, UserAnonymizeCascadeScope, identity.CommandID, commandObservation) {
	return mfaOTPNonissuedInputFixtureFor(t, UserAnonymizeCascadeScope{})
}

func mfaOTPNonissuedInputFixtureFor(t *testing.T, scope UserAnonymizeCascadeScope) (*Coordinator, UserAnonymizeCascadeScope, identity.CommandID, commandObservation) {
	t.Helper()
	observedScope, id, observed, _ := mfaOTPInputObservationFor(t, scope.TenantID, scope.UserID)
	binding, operation, err := decodeObservedScope(observed.scope)
	if err != nil {
		t.Fatal(err)
	}
	if operation == nil {
		t.Fatal("observed scope decoded without a feature operation")
	}
	q := claimRequest{safeFields: observed.scope, feature: operation}
	result := featureOutcome(binding, operation, identity.CommitOutcomeNotCommitted, 0)
	observed.result, err = encodeJournalResultFailure(q, result, 0, "denied")
	if err != nil {
		t.Fatal(err)
	}
	observed.state, observed.class = new("aborted"), new("denied")
	owner := &mfaOTPNonissuedFixtureOwner{operation: *operation}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	c := &Coordinator{registry: registry, keys: claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}}}
	return c, observedScope, id, observed
}

func TestMFAOTPNonissuedInputAuthenticatesTerminalDenialAndDisposedRetry(t *testing.T) {
	c, scope, id, observed := mfaOTPNonissuedInputFixture(t)
	plan, err := c.validateMFAOTPNonissuedInput(scope, id, observed, false)
	if err != nil || plan.MFACompletion == nil || plan.MFACompletion.UserID != scope.UserID {
		t.Fatal("original native terminal-denied wrapper did not authenticate", err)
	}
	if bytes.Contains(observed.plan, []byte("otp.attempt-custody")) || bytes.Contains(observed.plan, []byte("synthetic-native-attempt")) {
		t.Fatal("retained final replay plan contains original attempt custody")
	}
	observed.declaration = bytes.Clone(observed.plan)
	if _, err := c.validateMFAOTPNonissuedInput(scope, id, observed, true); err != nil {
		t.Fatal("exact disposed declaration was not retryable", err)
	}
	if _, err := c.validateMFAOTPNonissuedInput(scope, id, observed, false); err == nil {
		t.Fatal("unmarked final declaration impersonated input disposal")
	}
}

func TestMFAOTPNonissuedInputDoesNotRetireLiveOrUnprovedHistory(t *testing.T) {
	for _, variant := range []string{"pending", "committed", "conflict", "retired claim", "missing retained key", "foreign subject", "missing result", "missing plan", "changed declaration", "wrong profile", "unregistered operation"} {
		t.Run(variant, func(t *testing.T) {
			c, scope, id, observed := mfaOTPNonissuedInputFixture(t)
			switch variant {
			case "pending":
				observed.state = new("pending")
			case "committed":
				observed.state = new("committed")
				observed.class = new("committed")
			case "conflict":
				observed.class = new("conflict")
			case "retired claim":
				observed.retired = true
			case "missing retained key":
				delete(c.keys.retained, 1)
			case "foreign subject":
				scope.UserID = "other"
			case "missing result":
				observed.result = nil
			case "missing plan":
				observed.plan = nil
			case "changed declaration":
				observed.declaration = bytes.Clone(observed.plan)
			case "wrong profile":
				observed.preparationProfile = new(int16(3))
			case "unregistered operation":
				c.registry, _ = NewContributorRegistry([]Contributor{&totpAbortedEnrollmentOwner{}})
			}
			if _, err := c.validateMFAOTPNonissuedInput(scope, id, observed, false); err == nil {
				t.Fatal("unproved or live original became disposal-eligible")
			}
		})
	}
}

func TestMFAOTPNonissuedInputRequiresBoundedCoordinatorAndTransaction(t *testing.T) {
	c, scope, id, _ := mfaOTPNonissuedInputFixture(t)
	for _, ctx := range []context.Context{nil, context.Background()} {
		if got, err := c.StageUserAnonymizeMFAOTPNonissuedInputErasure(ctx, nil, scope, id, UserAnonymizeMFAOTPInputSelection{}); err == nil || got != (UserAnonymizeMFAOTPInputResult{}) {
			t.Fatal("unbounded/missing transaction reached owner storage")
		}
	}
}

func TestMFAOTPNonissuedInputMigrationIsSeparateExpansionAndValidation(t *testing.T) {
	history, err := (UserAnonymizeMFAOTPNonissuedInputMigrationSource{Version: 100, ValidationVersion: 101}).Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != 100 || history[1].Version() != 101 {
		t.Fatal("invalid additive migration history", err)
	}
}

type mfaOTPNonissuedFixtureOwner struct {
	totpAbortedEnrollmentOwner
	operation identity.FeatureOperation
}

func (o *mfaOTPNonissuedFixtureOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{o.operation}
}

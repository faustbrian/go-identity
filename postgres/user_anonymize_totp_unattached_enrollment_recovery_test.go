package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestTOTPUnattachedEnrollmentRecoveryRejectsUnboundInput(t *testing.T) {
	c, tx, _, original := passwordChangeRetirementFixture(t)
	selection := UserAnonymizeConsumerSelection{ID: "identity/mfa"}
	for _, ctx := range []context.Context{nil, context.Background()} {
		got, err := c.RecoverUserAnonymizeTOTPUnattachedEnrollment(ctx, tx, signupMaterialScope(), original, selection, nil)
		if !errors.As(err, new(identity.InvalidInputError)) || got.Held || got.Receipt != (identity.CommandResult{}) || tx.calls != 0 {
			t.Fatal("unbounded recovery reached original custody", got, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, id := range []identity.CommandID{"", "invalid", original} {
		got, err := c.RecoverUserAnonymizeTOTPUnattachedEnrollment(ctx, tx, signupMaterialScope(), id, selection, nil)
		if !errors.As(err, new(identity.InvalidInputError)) || got.Held || got.Receipt != (identity.CommandResult{}) || tx.calls != 0 {
			t.Fatal("unregistered input owner reached original custody", got, err)
		}
	}
}

func TestTOTPUnattachedEnrollmentRecoveryDiagnosticsAreRedacted(t *testing.T) {
	got := UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult{Held: true, Receipt: identity.CommandResult{Binding: codecBinding(), Outcome: identity.CommitOutcomeInProgress}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if fmt.Sprintf(verb, got) != "postgres.UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult(redacted)" {
			t.Fatal("recovery diagnostic disclosed original scope or progress")
		}
	}
}

func TestTOTPUnattachedEnrollmentRecoveryClosedDeclaration(t *testing.T) {
	_, original, observed := totpAbortedEnrollmentObservation(t, "totp")
	spec, _ := original.Feature()
	plan, err := decodeFeaturePlan(spec.Binding, [32]byte(observed.fingerprint), observed.declaration)
	if err != nil || !validTOTPUnattachedEnrollmentPreparation(spec.Binding, plan) {
		t.Fatal("native enrollment declaration rejected", err)
	}
	for _, variant := range []string{"owner", "operation", "subject", "lifecycle", "counters", "audit", "extra-custody"} {
		t.Run(variant, func(t *testing.T) {
			candidate, err := decodeFeaturePlan(spec.Binding, [32]byte(observed.fingerprint), observed.declaration)
			if err != nil {
				t.Fatal(err)
			}
			switch variant {
			case "owner":
				candidate.Feature.Contributor.Version++
			case "operation":
				candidate.Feature.Operation.OperationID = "identity.mfa.otp-verify"
			case "subject":
				candidate.SubjectType = "session"
			case "lifecycle":
				candidate.Lifecycle.BeforeVersion = 1
			case "counters":
				candidate.CommandCounters = nil
			case "audit":
				candidate.Audits[0].Required = false
			case "extra-custody":
				candidate.Capability = &CapabilityPlan{}
			}
			if validTOTPUnattachedEnrollmentPreparation(spec.Binding, candidate) {
				t.Fatal("incompatible declaration borrowed native enrollment recovery")
			}
		})
	}
	observed.plan, observed.result, observed.resultVersion, observed.class = nil, nil, nil, nil
	observed.state = new("pending")
	if _, _, err := observedCommandPlan(spec.Binding, &spec.Operation, observed); err == nil {
		t.Fatal("declaration alone broadened generic MFA enrollment recovery")
	}
}

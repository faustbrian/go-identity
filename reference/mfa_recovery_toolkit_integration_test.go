//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresIdentitytestMFARecoveryRegenerate(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_MFA_RECOVERY_REGENERATE_BINARY") == "" {
		t.Skip("no isolated identitytest consumer binary supplied")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, activeStepUpHTTP: true,
		regeneration: true, regenerationHTTP: true, passwordRecovery: true, mfaRecoveryToolkit: true,
	}, true)
}

func proveReferenceMFARecoveryToolkit(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_MFA_RECOVERY_REGENERATE_BINARY")
	referenceAdminThroughMFAWithStepUp(t, ctx, client, base, origin, features, workers, messages, "recovery-toolkit",
		"synthetic-registration-password", nil, func(challenge referenceAdminSigninContinuation) {
			if len(challenge.NextCode) != 6 {
				t.Fatal("fresh synthetic recovery action observation missing")
			}
			stepUp, err := identity.NewCommandID()
			if err != nil {
				t.Fatal("allocate fixture step-up command", err)
			}
			regenerate, err := identity.NewCommandID()
			if err != nil {
				t.Fatal("allocate fixture replacement command", err)
			}
			input := struct {
				referenceExternalAdminContinuation
				StepUpCommandID, StepUpCode, RegenerateCommandID string
			}{captureExternalAdminContinuation(t, challenge, base), string(stepUp), challenge.NextCode, string(regenerate)}
			runExternalAdminConsumer(t, ctx, binary, input, "TestReferenceMFARecoveryRegenerateLoopback",
				"IDENTITYTEST_REFERENCE_MFA_RECOVERY_REGENERATE_STDIN", "identitytest MFA recovery replacement verified", "reference_mfa_recovery_regenerate_test.go:")
		}, true)
}

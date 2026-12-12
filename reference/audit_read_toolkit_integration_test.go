//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

func proveExternalReferenceAuditRead(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, profile string, from, to time.Time, ids []identity.AuditID, admit func(identity.UserID)) bool {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_AUDIT_READ_BINARY")
	if binary == "" {
		return false
	}
	referenceAdminThroughMFA(t, ctx, client, base, origin, features, workers, messages, profile, "synthetic-registration-password", nil,
		func(challenge referenceAdminSigninContinuation) {
			input := struct {
				referenceExternalAdminContinuation
				From, To  time.Time
				RecordIDs []identity.AuditID
			}{captureExternalAdminContinuation(t, challenge, origin), from, to, ids}
			runExternalAdminConsumer(t, ctx, binary, input, "TestReferenceAuditReadLoopback", "IDENTITYTEST_REFERENCE_AUDIT_READ_STDIN",
				"identitytest native audit read verified", "reference_audit_read_test.go:")
		}, func(human organizationTestHuman) { admit(human.user) })
	return true
}

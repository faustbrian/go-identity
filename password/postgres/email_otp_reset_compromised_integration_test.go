//go:build integration

package passwordpostgres

import (
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	password "github.com/faustbrian/go-identity/password"
)

// An email-code reset for a compromised (disabled) password sends no code and
// leaves nothing pending, and answers exactly like an absent address: the
// same committed result, the same charged send limit and the same refusal
// inside it, so a compromised account cannot be told apart from a missing one.
func TestEmailOTPResetSuppressesCompromisedPassword(t *testing.T) {
	withNativeEmailOTPReset(t, func(f *nativeEmailOTPResetFixture) {
		installCredentialCompromise(t, f)
		material, err := f.service.base.repository.ReadPasswordCredential(f.ctx, password.CredentialKey{TenantID: signinTestTenant, SubjectID: f.user})
		if err != nil {
			t.Fatal(err)
		}
		a := material.Authority()
		compromise, err := NewPasswordCompromiseService(f.pool, PasswordCompromiseConfig{Repository: f.config.Repository, Coordinator: f.config.Coordinator, PolicyID: "incident-response", Cascade: testPasswordCompromiseCascade(t)})
		if err != nil {
			t.Fatal(err)
		}
		command, _ := identity.NewCommandID()
		if result, err := compromise.MarkCompromised(f.ctx, PasswordCompromiseRequest{TenantID: signinTestTenant, UserID: f.user, CommandID: command, ExpectedUserVersion: a.User.Version, ExpectedCredentialVersion: a.Credential.Version, ExpectedAuthorityVersion: a.AuthorityVersion, Reason: "credential found in a breach corpus", Caller: compromiseCaller()}); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("compromise the password", err)
		}
		counts := func() (deliveries, pending int) {
			t.Helper()
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.delivery_intents),(SELECT count(*) FROM identity.commands WHERE state='pending')`).Scan(&deliveries, &pending); err != nil {
				t.Fatal(err)
			}
			return
		}
		caller := authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "compromised-send", Request: authorization.Request{Tenant: signinTestTenant, Action: "identity.otp.send", Subject: authorization.Subject{ID: signinTestActor, Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.otp.send"}}}
		type answer struct {
			sent    otp.SendResult
			limited otp.SendResult
			refusal string
		}
		answers := make([]answer, 0, 2)
		for i, address := range []string{f.canonical, "absent-reset@example.test"} {
			destination, err := otp.NewDestinationInput(address)
			if err != nil {
				t.Fatal(err)
			}
			key, _ := identity.NewIdempotencyKey([]byte("compromised-send-" + strconv.Itoa(i)))
			request := otp.SendRequest{TenantID: signinTestTenant, Caller: caller, Flow: f.browserFor(t, address), Channel: otp.ChannelEmail, Destination: destination, Purpose: otp.PurposePasswordReset, TargetID: "identity.otp.password-reset", Network: "192.0.2.13", Device: "compromised-send-device", IdempotencyKey: key}
			deliveries, _ := counts()
			var real, decoys, realAfter, decoysAfter int
			challenges := `SELECT count(*) FILTER (WHERE NOT decoy),count(*) FILTER (WHERE decoy) FROM email_reset_codes.challenges`
			if err := f.pool.Raw().QueryRow(f.ctx, challenges).Scan(&real, &decoys); err != nil {
				t.Fatal(err)
			}
			sent, err := f.service.Send(f.ctx, request)
			if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("the send did not answer the neutral committed result", address, sent.Outcome, err)
			}
			// Both suppressions keep one decoy, as a real send keeps one challenge.
			if err := f.pool.Raw().QueryRow(f.ctx, challenges).Scan(&realAfter, &decoysAfter); err != nil || realAfter != real || decoysAfter != decoys+1 {
				t.Fatal("the suppressed send did not keep exactly one decoy", address, realAfter-real, decoysAfter-decoys, err)
			}
			if after, pending := counts(); after != deliveries || pending != 0 {
				t.Fatal("the send queued a code or left a pending command", address, after-deliveries, pending)
			}
			limitedKey, _ := identity.NewIdempotencyKey([]byte("compromised-limited-" + strconv.Itoa(i)))
			limited := request
			limited.IdempotencyKey = limitedKey
			again, err := f.service.Send(f.ctx, limited)
			if err == nil {
				t.Fatal("a second send inside the interval was not refused", address)
			}
			if _, pending := counts(); pending != 0 {
				t.Fatal("the refused send left a pending command", address)
			}
			sent.CommandID, again.CommandID = "", ""
			answers = append(answers, answer{sent: sent, limited: again, refusal: fmt.Sprintf("%T|%T", err, errors.Unwrap(err))})
		}
		if answers[0] != answers[1] {
			t.Fatal("a compromised account answered differently from an absent address", answers[0], answers[1])
		}
	})
}

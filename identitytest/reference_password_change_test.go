package identitytest_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func completeReferencePasswordChange(t *testing.T, ctx context.Context, browser *http.Client, origin *url.URL, oldPassword, newPassword, synchronizer string) {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("could not generate native change request key")
	}
	request := identitytest.PasswordChangeRequest{Client: browser, Origin: origin.String(), CurrentPassword: oldPassword,
		NewPassword: newPassword, SessionDisposition: "revoke-all", Synchronizer: synchronizer, RequestKey: "change-" + string(command)}
	wrong := request
	wrong.CurrentPassword = "incorrect-" + oldPassword
	wrong.RequestKey += "-denied"
	if response, err := identitytest.IdentitytestPasswordChange(t, ctx, wrong); err == nil || response != nil {
		if response != nil {
			_ = response.Body.Close()
		}
		t.Fatal("wrong password progressed beyond verification")
	}
	response, err := identitytest.IdentitytestPasswordChange(t, ctx, request)
	if err != nil {
		t.Fatal("public password change dialog failed")
	}
	var result struct {
		Changed              bool               `json:"changed"`
		CommitOutcome        string             `json:"commitOutcome"`
		CommandID            identity.CommandID `json:"commandID"`
		CredentialVersion    uint64             `json:"credentialVersion"`
		AuthorityInvalidated bool               `json:"authorityInvalidated"`
		Recovery             *struct {
			CommandID identity.CommandID `json:"commandID"`
		} `json:"recovery"`
	}
	if readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || !result.Changed || result.CommitOutcome != "committed" || result.CommandID == "" || result.CredentialVersion != 2 || !result.AuthorityInvalidated || result.Recovery == nil || result.Recovery.CommandID != result.CommandID || len(response.Cookies()) != 0 {
		t.Fatalf("native password change did not commit and revoke (HTTP %d)", response.StatusCode)
	}
}

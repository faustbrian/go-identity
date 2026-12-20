package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

func TestSAMLLogoutHTTPPostSelectionErrorPreservesExistingWirePolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cause  error
		local  saml.LocalRevocation
		status int
	}{
		{"committed-provider-failure", sso.ErrUnavailable, saml.LocalRevocation{SessionID: "private-local-session", Version: 9, Committed: true}, http.StatusServiceUnavailable},
		{"committed-provider-timeout", context.DeadlineExceeded, saml.LocalRevocation{SessionID: "private-local-session", Version: 9, Committed: true}, http.StatusServiceUnavailable},
		{"local-unknown", sso.ErrUnavailable, saml.LocalRevocation{SessionID: "private-local-session", Version: 9, ReconciliationRequired: true}, http.StatusServiceUnavailable},
		{"local-denied", sso.ErrForbidden, saml.LocalRevocation{SessionID: "private-local-session", Version: 9}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSAMLLogoutHTTPFixture(t)
			f.owner.response = func(context.Context, SAMLLogoutResponseRequest) (SAMLLogoutResponseResult, error) {
				return SAMLLogoutResponseResult{LocalRevocation: tc.local, FinalRedirect: samlLogoutHTTPFinish}, saml.LogoutError{LocalRevocation: tc.local, Cause: tc.cause}
			}
			response := f.serve(f.request("SAMLResponse"))
			assertSAMLLogoutHTTPDenied(t, f, response, tc.status)
			if strings.Contains(response.Body.String(), tc.local.SessionID) {
				t.Fatal("SLO wire disclosed local session projection")
			}
		})
	}
}

func TestSAMLLogoutResponseResultRequiresExplicitLocalProjection(t *testing.T) {
	result := SAMLLogoutResponseResult{LocalRevocation: saml.LocalRevocation{SessionID: "private-local-session", Version: 9, Committed: true}, FinalRedirect: samlLogoutHTTPFinish}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if text := fmt.Sprintf(verb, result); strings.Contains(text, result.LocalRevocation.SessionID) || strings.Contains(text, result.FinalRedirect) {
			t.Fatal("implicit formatting disclosed logout custody")
		}
	}
	if wire, err := json.Marshal(result); len(wire) != 0 || !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("implicit JSON encoded selected logout custody")
	}
}

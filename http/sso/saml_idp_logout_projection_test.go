package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

func TestSAMLIDPLogoutHTTPKeepsPluralProjectionOffTheWire(t *testing.T) {
	locals := []saml.LocalRevocation{{SessionID: "private-first-session", Version: 3, Committed: true}, {SessionID: "private-second-session", Version: 8, Committed: true}}
	for _, tc := range []struct {
		name   string
		cause  error
		wire   bool
		status int
	}{
		{"fresh-signed-reply", nil, true, http.StatusOK},
		{"settled-replay", nil, false, http.StatusNoContent},
		{"post-selection-failure", saml.IDPLogoutError{LocalRevocations: locals, Cause: sso.ErrUnavailable}, true, http.StatusServiceUnavailable},
		{"pre-selection-invalid", saml.InvalidLogoutRequestError{}, false, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSAMLLogoutHTTPFixture(t)
			f.owner.request = func(context.Context, SAMLLogoutRequest) (SAMLLogoutRequestResult, error) {
				out := SAMLLogoutRequestResult{LocalRevocations: locals}
				if tc.wire {
					out.Destination, out.SAMLResponse = samlLogoutHTTPEndpoint, f.signedResponse
				}
				return out, tc.cause
			}
			r := f.serve(f.request("SAMLRequest"))
			if r.Code != tc.status || len(r.Header().Values("Set-Cookie")) != 0 || r.Header().Get("Location") != "" {
				t.Fatal("plural projection changed SLO status or browser authority", r.Code)
			}
			for _, local := range locals {
				if strings.Contains(r.Body.String(), local.SessionID) {
					t.Fatal("SLO wire disclosed a local session")
				}
			}
			if !tc.wire && r.Code == http.StatusNoContent && r.Body.Len() != 0 {
				t.Fatal("replay projection generated a response body")
			}
			if tc.cause != nil && strings.Contains(r.Body.String(), f.signedResponse) {
				t.Fatal("post-selection error disclosed signed response wire")
			}
		})
	}
	if wire, err := json.Marshal(SAMLLogoutRequestResult{LocalRevocations: locals}); len(wire) != 0 || !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("plural result implicitly serialized custody")
	}
}

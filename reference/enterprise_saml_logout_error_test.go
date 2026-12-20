package reference

import (
	"errors"
	"testing"

	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

func TestReferenceSAMLSPLogoutResponseKeepsLocalOutcomeWithErrors(t *testing.T) {
	for _, local := range []saml.LocalRevocation{
		{SessionID: "original-selected-session", Version: 5},
		{SessionID: "original-selected-session", Version: 5, Committed: true},
		{SessionID: "original-selected-session", Version: 5, ReconciliationRequired: true},
	} {
		cause := saml.LogoutError{LocalRevocation: local, Cause: sso.ErrUnavailable}
		for _, err := range []error{nil, cause} {
			out, got := projectEnterpriseSAMLLogoutResponse(ssopg.ProviderSAMLLogoutResponseResult{LocalRevocation: local}, err)
			if out.LocalRevocation != local || out.FinalRedirect != "" {
				t.Fatal("Reference erased the native local outcome or invented provider navigation")
			}
			if err == nil {
				if got != nil {
					t.Fatal("projection manufactured an error")
				}
				continue
			}
			selected, ok := errors.AsType[saml.LogoutError](got)
			if !ok || selected.LocalRevocation != local || !errors.Is(got, sso.ErrUnavailable) {
				t.Fatal("Reference changed native typed error projection or cause")
			}
		}
	}
}

func TestReferenceSAMLSPLogoutInvalidRelayDoesNotSelectASession(t *testing.T) {
	owner := enterpriseSAMLHTTP{}
	out, err := owner.SettleSAMLLogoutResponseWithRelayState(t.Context(), ssohttp.SAMLLogoutResponseRequest{}, "")
	if !errors.Is(err, sso.ErrInvalidInput) || out.LocalRevocation != (saml.LocalRevocation{}) || out.FinalRedirect != "" {
		t.Fatal("invalid relay fabricated a local revocation or changed input classification")
	}
	if _, invalid := errors.AsType[saml.InvalidLogoutRequestError](err); !invalid {
		t.Fatal("invalid relay lost distinct pre-selection error")
	}
	if _, selected := errors.AsType[saml.LogoutError](err); selected {
		t.Fatal("invalid relay exposed a selected-session error")
	}
}

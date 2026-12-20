package reference

import (
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

func TestReferenceSAMLIDPLogoutKeepsEveryNativeLocalOutcomeAndCause(t *testing.T) {
	for _, state := range []string{"committed", "not-committed", "unknown"} {
		locals := []saml.LocalRevocation{{SessionID: "original-first-session", Version: 3, Committed: state == "committed", ReconciliationRequired: state == "unknown"}, {SessionID: "original-second-session", Version: 9, Committed: state == "committed", ReconciliationRequired: state == "unknown"}}
		for _, cause := range []error{nil, saml.IDPLogoutError{LocalRevocations: locals, Cause: sso.ErrUnavailable}} {
			native := ssopg.ProviderSAMLIDPLogoutRelayResult{ProviderSAMLIDPLogoutResult: ssopg.ProviderSAMLIDPLogoutResult{LocalRevocations: locals}}
			out, err := projectEnterpriseSAMLIDPLogoutRequest(native, cause)
			if !reflect.DeepEqual(out.LocalRevocations, locals) || out.SAMLResponse != "" || out.Destination != "" || out.RelayState != "" {
				t.Fatal("Reference erased a local outcome or invented reply wire")
			}
			if cause != nil {
				projected, ok := errors.AsType[saml.IDPLogoutError](err)
				if !ok || !reflect.DeepEqual(projected.LocalRevocations, locals) || !errors.Is(err, sso.ErrUnavailable) {
					t.Fatal("Reference changed the typed native outcome or error cause")
				}
			} else if err != nil {
				t.Fatal("Reference manufactured an error")
			}
			out.LocalRevocations[0].Version++
			if locals[0].Version != 3 {
				t.Fatal("consumer result mutation changed the original native local projection")
			}
		}
	}
}

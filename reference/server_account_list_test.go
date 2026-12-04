package reference

import (
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestLinkedAccountListAndUserStatusComposeTogether(t *testing.T) {
	feature := func(operation string, csrf identityhttp.CSRFPolicy) *identityhttp.Feature {
		t.Helper()
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "identity", OperationID: operation, CSRF: csrf, MaximumSerializedBytes: 16384,
			Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		})
		if err != nil {
			t.Fatal(err)
		}
		f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: []identityhttp.OperationDescriptor{op}})
		if err != nil {
			t.Fatal(err)
		}
		return &f
	}
	accounts := feature("identity.account.list", identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone})
	status := feature("identity.admin.user-ban", identityhttp.CSRFPolicy{
		Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny,
	})
	combined, err := combineCoreAccountHTTPFeatures(accounts, status)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{*combined}})
	if err != nil || len(ops) != 2 || ops[0].Record.OperationID != "identity.account.list" || ops[1].Record.OperationID != "identity.admin.user-ban" {
		t.Fatal("selected linked account list displaced the existing user status operation", err)
	}
}

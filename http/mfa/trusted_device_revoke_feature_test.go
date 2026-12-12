package mfahttp

import (
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestTrustedDeviceRevokeFeatureIsOptIn(t *testing.T) {
	c, owner, _, _, request := trustedDeviceRevokeFixture(t)
	feature, err := NewFeature(FeatureConfig{TrustedDeviceRevoke: &c})
	if err != nil {
		t.Fatal("revocation must not require unrelated MFA routes", err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(operations) != 1 || operations[0].Record.OperationID != "identity.mfa.trusted-device-revoke" || operations[0].Wire == nil {
		t.Fatal("selected revocation did not expose exactly its own descriptor and wire", err)
	}
	w := httptest.NewRecorder()
	operations[0].Handler.ServeHTTP(w, request)
	if w.Code != 200 || owner.calls != 1 {
		t.Fatal("selected descriptor did not reach native revocation", w.Code)
	}
	enable, _, _, _, _ := enableFixture(t)
	other, err := NewFeature(FeatureConfig{Enable: &enable})
	if err != nil || len(other.Operations()) != 1 || other.Operations()[0].Record.OperationID != "identity.mfa.enable" {
		t.Fatal("unselected revocation leaked into another MFA feature", err)
	}
}

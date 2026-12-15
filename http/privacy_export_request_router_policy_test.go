package identityhttp

import "testing"

func TestPrivacyExportRequestSelectsExactProtectedEnvelope(t *testing.T) {
	if !sessionMutationRejectsTrailers("/v1/privacy-export/request") {
		t.Fatal("privacy request did not select the protected request envelope")
	}
	if sessionMutationRejectsTrailers("/v1/privacy-export/request-preview") {
		t.Fatal("privacy request selected the envelope for a different path")
	}
}

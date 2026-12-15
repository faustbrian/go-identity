package identityhttp

import "testing"

func TestBearerAuthorizeUsesProtectedRequestEnvelope(t *testing.T) {
	if !sessionMutationRejectsTrailers("/v1/session/bearer-authorize") {
		t.Fatal("bearer authorization does not select the protected request envelope")
	}
	if sessionMutationRejectsTrailers("/v1/session/bearer-authorize-preview") {
		t.Fatal("bearer authorization envelope must be selected by its exact path")
	}
}

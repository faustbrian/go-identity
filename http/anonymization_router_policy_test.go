package identityhttp

import "testing"

func TestAnonymizationRouterSelectsExistingNoTrailerPolicy(t *testing.T) {
	if !sessionMutationRejectsTrailers("/v1/user/anonymize") {
		t.Fatal("the canonical anonymization route did not select the protected write policy")
	}
	if sessionMutationRejectsTrailers("/v1/user/anonymize-preview") {
		t.Fatal("the canonical selection changed a different path")
	}
}

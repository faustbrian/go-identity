package identityhttp

import "testing"

func TestBearerIssueUsesProtectedRequestEnvelope(t *testing.T) {
	if !sessionMutationRejectsTrailers("/v1/session/bearer-issue") {
		t.Fatal("bearer issue does not select the protected request envelope")
	}
	if sessionMutationRejectsTrailers("/v1/session/bearer-issue-preview") {
		t.Fatal("the bearer issue envelope must be selected by its exact path")
	}
}

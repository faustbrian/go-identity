package postgres

import "testing"

func TestAssertionOneTapSignupRejectsMissingAuthority(t *testing.T) {
	start, complete, err := NewAssertionOneTapSignupServices(nil, OneTapSignupConfig{})
	if err == nil || start != nil || complete != nil {
		t.Fatal("missing explicit signup authority enabled One Tap creation")
	}
}

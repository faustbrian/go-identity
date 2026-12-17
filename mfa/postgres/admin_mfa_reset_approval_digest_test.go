package mfapostgres

import "testing"

func TestAdminMFAResetApprovalDigestUsesCanonicalIntentOwner(t *testing.T) {
	original := resetApprovalOriginalFixture(t)
	want, err := original.intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	got, err := original.digest()
	if err != nil || got != want {
		t.Fatalf("native approval digest diverged from canonical intent owner: %v", err)
	}
	args, err := original.args()
	if err != nil || len(args) != 16 || string(args[8].([]byte)) != string(want[:]) {
		t.Fatal("native storage did not bind canonical intent digest", err)
	}
	original.approverAuthorityVersion = 0
	if got, err := original.digest(); err == nil || got != ([32]byte{}) {
		t.Fatal("canonical codec bypassed original native custody validation")
	}
}

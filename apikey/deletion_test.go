package apikey_test

import (
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

func TestDeletionKeyCommandRetainsOriginalClosedScope(t *testing.T) {
	r := apikey.DeletionKeyCommand{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", OriginalCommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant", UserID: "subject", CascadeID: "AwMDAwMDAwMDAwMDAwMDAw", Generation: 1, UserVersion: 3, AuthorityVersion: 4, PrivacyEpoch: 2}
	if r.Validate() != nil {
		t.Fatal("original deletion batch rejected")
	}
	for _, change := range []func(*apikey.DeletionKeyCommand){func(r *apikey.DeletionKeyCommand) { r.CommandID = "" }, func(r *apikey.DeletionKeyCommand) { r.OriginalCommandID = r.CommandID }, func(r *apikey.DeletionKeyCommand) { r.TenantID = "" }, func(r *apikey.DeletionKeyCommand) { r.UserID = "" }, func(r *apikey.DeletionKeyCommand) { r.CascadeID = "" }, func(r *apikey.DeletionKeyCommand) { r.Generation = 2 }, func(r *apikey.DeletionKeyCommand) { r.UserVersion = 0 }, func(r *apikey.DeletionKeyCommand) { r.AuthorityVersion = 0 }, func(r *apikey.DeletionKeyCommand) { r.PrivacyEpoch = 0 }, func(r *apikey.DeletionKeyCommand) { r.ExpectedCheckpointVersion = ^uint64(0) }} {
		bad := r
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("unbound deletion batch accepted")
		}
	}
}

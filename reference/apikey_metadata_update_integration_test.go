//go:build integration

package reference_test

import (
	"maps"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

// The existing selected update journey supplies real registration, bearer,
// current membership and PostgreSQL ownership. This profile adds only metadata.
func proveReferenceAPIKeyMetadataReplacement(t *testing.T, call func(string, map[string]any, apikey.Authentication) (int, referenceUpdateReply), read func() apikey.Record, caller apikey.Authentication, before apikey.Record, original map[string]any, replaced referenceUpdateReply) uint64 {
	t.Helper()
	if after := read(); !maps.Equal(after.Metadata.Fields(), replaced.Key.Metadata) || after.Owner != before.Owner || after.ExpiresAt != before.ExpiresAt || after.PreviousID != before.PreviousID || after.ConfigurationID != before.ConfigurationID || after.AuthorityVersion != before.AuthorityVersion {
		t.Fatal("persisted metadata changed immutable credential identity")
	}
	changed := maps.Clone(original)
	changed["metadata"] = map[string]string{"label": "different intent"}
	if status, out := call("reference-update-name-original", changed, caller); status != 409 || out.Committed {
		t.Fatal("same-key metadata replacement executed different intent", status)
	}
	body := maps.Clone(original)
	delete(body, "metadata")
	body["expectedVersion"] = replaced.Key.Version
	status, preserved := call("reference-metadata-preserve", body, caller)
	if status != 200 || !preserved.Committed || !maps.Equal(preserved.Key.Metadata, replaced.Key.Metadata) || preserved.Key.Version != replaced.Key.Version+1 || preserved.Key.AuthorityVersion != before.AuthorityVersion {
		t.Fatal("omitted metadata erased fields or changed security epoch", status)
	}
	body["expectedVersion"] = preserved.Key.Version
	replacementFields := map[string]string{"label": "replacement without cost center"}
	body["metadata"] = replacementFields
	status, replacedAgain := call("reference-metadata-replace-complete-object", body, caller)
	if status != 200 || !replacedAgain.Committed || !maps.Equal(replacedAgain.Key.Metadata, replacementFields) || !maps.Equal(read().Metadata.Fields(), replacedAgain.Key.Metadata) || replacedAgain.Key.Version != preserved.Key.Version+1 || replacedAgain.Key.AuthorityVersion != before.AuthorityVersion {
		t.Fatal("metadata replacement merged omitted fields or changed security epoch", status)
	}
	body["expectedVersion"] = replacedAgain.Key.Version
	body["metadata"] = map[string]string{}
	status, cleared := call("reference-metadata-clear", body, caller)
	if status != 200 || !cleared.Committed || len(cleared.Key.Metadata) != 0 || cleared.Key.Version != replacedAgain.Key.Version+1 || cleared.Key.AuthorityVersion != before.AuthorityVersion || cleared.Key.RootVersion != before.RootVersion || len(read().Metadata.Fields()) != 0 {
		t.Fatal("explicit empty metadata failed to clear exactly", status)
	}
	return cleared.Key.Version
}

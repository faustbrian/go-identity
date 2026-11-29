package scimhttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func FuzzManagedConnectionDeleteSelector(f *testing.F) {
	f.Add([]byte(`{"connectionID":"AQIDBAUGBwgJCgsMDQ4PEA","expectedVersion":1}`))
	f.Add([]byte(`{"connectionID":"AQIDBAUGBwgJCgsMDQ4PEA","expectedVersion":0}`))
	f.Add([]byte(`{"expectedVersion":1}`))
	decoder, err := identityhttp.NewRequestDecoder(identityhttp.Limits{
		MaximumHeaderBytes: 4096, MaximumURLBytes: 1024, MaximumBodyBytes: 4096,
		MaximumDecodedBytes: 4096, MaximumFields: 32, MaximumDepth: 8,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 4097 {
			return
		}
		request := httptest.NewRequest(http.MethodPost, managedConnectionDeletePath, bytes.NewReader(input))
		request.Header.Set("Content-Type", "application/json")
		got, err := decodeManagedConnectionDelete(request, decoder)
		if err != nil {
			return
		}
		var names map[string]json.RawMessage
		if len(input) > 4096 || got.Validate() != nil || json.Unmarshal(input, &names) != nil || len(names) != 2 ||
			len(names["connectionID"]) == 0 || len(names["expectedVersion"]) == 0 {
			t.Fatal("decoder accepted a value outside the bounded exact selector contract")
		}
	})
}

func TestManagedConnectionDeleteProjectionPreservesCleanupState(t *testing.T) {
	for _, tt := range []struct {
		status organization.LifecycleCascadeStatus
		want   string
		limits []organization.CascadeExternalLimitation
	}{
		{status: organization.CascadeDeletionPending, want: "deletion-pending"},
		{status: organization.CascadeUnknown, want: "outcome-unknown", limits: []organization.CascadeExternalLimitation{{ConsumerID: "sso", Code: organization.CascadeExternalOutcomeUnknown}}},
		{status: organization.CascadeCompletedLocalWithExternalLimitation, want: "completed-local-with-external-limitation", limits: []organization.CascadeExternalLimitation{{ConsumerID: "sso", Code: organization.CascadeExternalDeleteUnsupported}}},
		{status: organization.CascadeDeleted, want: "deleted"},
		{status: organization.CascadeActive},
	} {
		result := scim.ConnectionDeleteResult{Deletion: scim.ConnectionDeletion{LocalAuthorityDenied: true, Cascade: organization.LifecycleCascadeResult{
			CascadeID: "AQIDBAUGBwgJCgsMDQ4PEA", Generation: 5, Status: tt.status, ExternalLimitations: tt.limits,
		}}}
		out, err := projectManagedConnectionDelete(result)
		if tt.want == "" {
			if err == nil {
				t.Fatal("unrelated lifecycle status was projected as deletion")
			}
			continue
		}
		if err != nil || !out.Deletion.LocalAuthorityDenied || out.Deletion.Cascade.CascadeID != result.Deletion.Cascade.CascadeID ||
			out.Deletion.Cascade.Generation != 5 || out.Deletion.Cascade.Status != tt.want || len(out.Deletion.Cascade.ExternalLimitations) != len(tt.limits) {
			t.Fatalf("status %d did not preserve the exact deletion observation: %+v, %v", tt.status, out, err)
		}
		wire, err := json.Marshal(out)
		if err != nil || len(wire) == 0 || out.Deletion.Cascade.ExternalLimitations == nil {
			t.Fatal("deletion projection has no bounded array representation", err)
		}
	}
}

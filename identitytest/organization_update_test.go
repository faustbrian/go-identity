package identitytest_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestOrganizationUpdateKeepsExactVersionAndResponse(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/organization/update" || r.URL.RawQuery != "" ||
			r.Header.Get("Authorization") != "Bearer "+organizationCreateBearer || r.Header.Get("Idempotency-Key") != "update-original" || len(r.Cookies()) != 0 {
			t.Error("received a different organization operation or request custody")
		}
		var body struct {
			OrganizationID string `json:"organizationID"`
			Version        uint64 `json:"organizationVersion"`
			Name           string `json:"name"`
			Slug           string `json:"slug"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil || body.OrganizationID != "Organization-A" || body.Version != 7 || body.Name != "Updated Örganization" || body.Slug != "updated-organization" {
			t.Error("received a different update intent")
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"conflict"}`)
	}))
	t.Cleanup(server.Close)
	base := organizationCreateRequest(t, server)
	request := identitytest.OrganizationUpdateRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer,
		OrganizationID: "Organization-A", OrganizationVersion: 7, Name: "Updated Örganization", Slug: "updated-organization", RequestKey: "update-original"}
	response, err := identitytest.IdentitytestOrganizationUpdate(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("fixture did not return the native update response", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusConflict || string(body) != `{"error":"conflict"}` || calls.Load() != 1 {
		t.Fatal("fixture consumed or reclassified the native response", err)
	}
	for _, version := range []uint64{0, ^uint64(0)} {
		request.OrganizationVersion = version
		if got, err := identitytest.IdentitytestOrganizationUpdate(t, t.Context(), request); got != nil || err == nil || calls.Load() != 1 {
			t.Fatal("an unusable expected version reached the service")
		}
	}
}

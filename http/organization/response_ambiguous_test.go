package organizationhttp_test

import (
	"encoding/json"
	"net/http"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

// A mutation the owner ran, whose receipt nothing ties to this request,
// answers an unknown outcome and withholds the owner-supplied command: never
// "none", which would tell the client nothing happened.
const ambiguousMutationBody = `{"committed":false,"commitOutcome":"unknown","error":"unavailable"}`

func assertAmbiguousMutation(t *testing.T, w interface {
	Result() *http.Response
}, code int, body string) {
	t.Helper()
	var got, want map[string]any
	if code != 503 || json.Unmarshal([]byte(body), &got) != nil || json.Unmarshal([]byte(ambiguousMutationBody), &want) != nil {
		t.Fatal("ambiguous mutation status or body", code, body)
	}
	if len(got) != len(want) {
		t.Fatal("ambiguous mutation body is not exactly the unknown answer", body)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatal("ambiguous mutation body is not exactly the unknown answer", body)
		}
	}
}

func TestOrganizationAmbiguousMutationsAnswerUnknown(t *testing.T) {
	t.Run("binding mismatch", func(t *testing.T) {
		f, p, h := lifecycleFixture(t, organization.Archive)
		p.change = func(o *organization.StoreResult) { o.Receipt.Binding.ActorID = "other" }
		w := serve(t, h, lifecycleRequest(f, organization.Archive, lifecycleBody))
		assertAmbiguousMutation(t, w, w.Code, w.Body.String())
	})
	t.Run("organization epoch", func(t *testing.T) {
		f, p, h := lifecycleFixture(t, organization.Archive)
		p.change = func(o *organization.StoreResult) {
			o.Receipt.Feature.BeforeVersion, o.Receipt.Feature.AfterVersion = 8, 9
		}
		w := serve(t, h, lifecycleRequest(f, organization.Archive, lifecycleBody))
		assertAmbiguousMutation(t, w, w.Code, w.Body.String())
	})
	t.Run("invitation epoch", func(t *testing.T) {
		f, p := newFixture(t), newInvitationExpirePort(t)
		p.result.Receipt.Feature.BeforeVersion, p.result.Receipt.Feature.AfterVersion = 8, 9
		h := invitationExpireHandler(t, f, p)
		w := serve(t, h, request(f, "/v1/organization/invitation/expire", expireInput, false))
		assertAmbiguousMutation(t, w, w.Code, w.Body.String())
	})
	t.Run("active selection before version", func(t *testing.T) {
		f := newFixture(t)
		p := &activeOrganizationPort{zeroBefore: true}
		f.c.Service, f.c.AdminRate, f.c.ActiveOrganization = nil, nil, p
		feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, ActiveSet: true})
		if err != nil {
			t.Fatal(err)
		}
		h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		w := serve(t, h, request(f, "/v1/organization/active-set", `{"organizationID":"organization-a"}`, true))
		assertAmbiguousMutation(t, w, w.Code, w.Body.String())
	})
}

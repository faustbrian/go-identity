package anonymoushttp_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/faustbrian/go-identity/anonymous"
	identityhttp "github.com/faustbrian/go-identity/http"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func TestUpgradeSelectedDisplayNameKeepsAdmissionClosed(t *testing.T) {
	for _, test := range []struct {
		name, field, decision string
		selected              bool
		want                  int
	}{
		{"selected-name", "profile.display_name", "keep_source", true, 200},
		{"default-name", "profile.display_name", "keep_source", false, 400},
		{"selected-target", "profile.display_name", "keep_target", true, 200},
		{"email", "identifier.email", "keep_source", true, 400},
		{"phone", "identifier.phone", "keep_source", true, 400},
		{"username", "identifier.username", "keep_source", true, 400},
		{"cart", "application.cart", "keep_source", true, 400},
		{"image", "profile.image", "keep_source", true, 400},
		{"merge", "profile.display_name", "merge", true, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, owner, sources, request := upgradeFixture(t)
			constructor := anonymoushttp.NewUpgradeHandler
			if test.selected {
				constructor = anonymoushttp.NewUpgradeHandlerWithDisplayNameTransfer
			}
			handler, err := constructor(config)
			if err != nil {
				t.Fatal(err)
			}
			body := `{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":1,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":[{"field":"` + test.field + `","disposition":"` + test.decision + `"}]}`
			r := replaceBody(request(), body)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, r)
			if response.Code != test.want {
				t.Fatal("selected admission result", response.Code)
			}
			if test.want != http.StatusOK {
				if owner.calls != 0 || sources.reads != 0 || sources.proofs != 0 {
					t.Fatal("unsupported transfer reached native authority")
				}
				return
			}
			want := anonymous.KeepTarget
			if test.decision == "keep_source" {
				want = anonymous.KeepSource
			}
			if owner.calls != 1 || len(owner.request.Plan.Conflicts) != 1 || owner.request.Plan.Conflicts[0] != (anonymous.Conflict{Field: test.field, Disposition: want}) || len(response.Result().Cookies()) != 0 {
				t.Fatal("selected transport changed native decision or replay delivery")
			}
		})
	}
}

func TestUpgradeSelectedDisplayNameFeatureAndWireAgree(t *testing.T) {
	c, owner, _, request := upgradeFixture(t)
	feature, err := anonymoushttp.NewUpgradeFeatureWithDisplayNameTransfer(c)
	if err != nil {
		t.Fatal(err)
	}
	services := identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, services)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", "/v1/anonymous/upgrade", "post", "requestBody", "content", "application/json", "schema"} {
		var found bool
		node, found = node.Lookup(key)
		if !found {
			t.Fatal("selected request schema missing")
		}
	}
	validCalls := 0
	for _, test := range []struct {
		name, conflicts string
		valid           bool
	}{
		{"selected-name", `[{"field":"profile.display_name","disposition":"keep_source"}]`, true},
		{"mixed-duplicate", `[{"field":"profile.display_name","disposition":"keep_target"},{"field":"profile.display_name","disposition":"keep_source"}]`, false},
		{"reversed-duplicate", `[{"field":"profile.display_name","disposition":"keep_source"},{"field":"profile.display_name","disposition":"keep_target"}]`, false},
		{"duplicate-target", `[{"field":"identifier.email","disposition":"keep_target"},{"field":"identifier.email","disposition":"keep_target"}]`, false},
		{"identifier-transfer", `[{"field":"identifier.email","disposition":"keep_source"}]`, false},
		{"distinct-fields", `[{"field":"profile.display_name","disposition":"keep_source"},{"field":"identifier.email","disposition":"keep_target"}]`, true},
		{"empty-plan", `[]`, true},
	} {
		body := `{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":1,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":` + test.conflicts + `}`
		instance, err := parse.JSON(t.Context(), bytes.NewBufferString(body), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{})
		if err != nil || report.Valid() != test.valid {
			t.Fatal("wire broadened or omitted selected transfer", test.name, err)
		}
		response := httptest.NewRecorder()
		h.ServeHTTP(response, replaceBody(request(), body))
		want := 400
		if test.valid {
			want = 200
			validCalls++
		}
		if response.Code != want {
			t.Fatal("selected feature disagrees with wire", response.Code)
		}
	}
	if owner.calls != validCalls {
		t.Fatal("selected feature called native for denied field")
	}
}

func TestUpgradeSelectedDisplayNameComposesSiblingOperationsOnce(t *testing.T) {
	signin, _, signinRequest := signinFixture(t)
	deletion, deleted, _, deleteRequest := deletionFixture(t)
	upgrade, upgraded, _, upgradeRequest := upgradeFixture(t)
	siblings, err := anonymoushttp.NewFeature(anonymoushttp.FeatureConfig{Signin: &signin, Deletion: &deletion})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := anonymoushttp.NewUpgradeFeatureWithDisplayNameTransfer(upgrade)
	if err != nil {
		t.Fatal(err)
	}
	doc := identityhttp.DocumentConfig{Title: "Identity", Version: "1"}
	if _, _, err := identityhttp.NewDocumentedHandler(t.Context(), doc, identityhttp.FeatureServices{Features: []identityhttp.Feature{siblings, selected}}); err == nil {
		t.Fatal("separate sibling registration accepted duplicate feature identity")
	}
	operations := append(siblings.Operations(), selected.Operations()...)
	combined, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/anonymous", Operations: operations})
	if err != nil {
		t.Fatal(err)
	}
	handler, _, err := identityhttp.NewDocumentedHandler(t.Context(), doc, identityhttp.FeatureServices{Features: []identityhttp.Feature{combined}})
	if err != nil {
		t.Fatal(err)
	}
	selectedRequest := replaceBody(upgradeRequest(), `{"guestID":"AgICAgICAgICAgICAgICAg","expectedVersion":1,"proofID":"AQEBAQEBAQEBAQEBAQEBAQ","conflicts":[{"field":"profile.display_name","disposition":"keep_source"}]}`)
	for _, test := range []struct {
		request *http.Request
		status  int
	}{
		{signinRequest(), 403}, {deleteRequest(), 200}, {selectedRequest, 200},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, test.request)
		if response.Code != test.status {
			t.Fatal("combined feature lost selected sibling route", test.request.URL.Path, response.Code)
		}
	}
	if deleted.calls != 1 || upgraded.calls != 1 {
		t.Fatal("combined routes did not retain actual owners")
	}
}

func ExampleNewUpgradeFeatureWithDisplayNameTransfer() {
	compose := func(signin anonymoushttp.SigninConfig, deletion anonymoushttp.DeletionConfig, upgrade anonymoushttp.UpgradeConfig) (identityhttp.Feature, error) {
		siblings, err := anonymoushttp.NewFeature(anonymoushttp.FeatureConfig{Signin: &signin, Deletion: &deletion})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		selected, err := anonymoushttp.NewUpgradeFeatureWithDisplayNameTransfer(upgrade)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		// Both constructors use identity/anonymous: register their operations
		// together as one feature, not as two FeatureServices entries.
		operations := append(siblings.Operations(), selected.Operations()...)
		return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/anonymous", Operations: operations})
	}
	_ = compose
}

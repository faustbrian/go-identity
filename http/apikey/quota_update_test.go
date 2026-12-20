package apikeyhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestQuotaReductionWireRejectsInvalidOrNullDefinition(t *testing.T) {
	for _, definition := range []string{"null", "{}", "[]", "not JSON"} {
		t.Run(definition, func(t *testing.T) {
			got, err := quotaReductionWire(&identityhttp.WireOperation{Definition: []byte(definition)})
			if !errors.Is(err, identityhttp.ErrInvalidInput) || got != nil {
				t.Fatal("invalid internal metadata must not be published", err)
			}
		})
	}
}

func TestQuotaReductionWireIsExplicitAndKeepsOriginalUpdateIntent(t *testing.T) {
	body := strings.TrimSuffix(updateJSON, "}") + `,"quotaCapacity":2}`
	f, o := updateFixture(t)
	w := httptest.NewRecorder()
	fixtureHandler(t, f).ServeHTTP(w, f.request("update", body))
	if w.Code != 400 || o.calls != 0 {
		t.Fatal("ordinary update accepted unselected quota mutation", w.Code)
	}
	f.config.QuotaReduction = true
	w = httptest.NewRecorder()
	fixtureHandler(t, f).ServeHTTP(w, f.request("update", body))
	if w.Code != http.StatusForbidden || o.calls != 1 || o.request.QuotaCapacity == nil || *o.request.QuotaCapacity != 2 || o.request.KeyID != "key-a" || o.request.ExpectedVersion != 1 || o.request.Network != "198.51.100.1" {
		t.Fatal("selected quota reduction lost original native input", w.Code)
	}
	for _, bad := range []string{updateJSON, strings.TrimSuffix(updateJSON, "}") + `,"quotaCapacity":null}`, strings.TrimSuffix(updateJSON, "}") + `,"quotaCapacity":0}`} {
		w = httptest.NewRecorder()
		fixtureHandler(t, f).ServeHTTP(w, f.request("update", bad))
		if w.Code != 400 || o.calls != 1 {
			t.Fatal("ambiguous quota mutation reached native authority", w.Code)
		}
	}
	f.config.OrganizationOwned = true
	if _, err := NewFeature(f.config); err == nil {
		t.Fatal("quota opt-in silently selected organization management")
	}
}

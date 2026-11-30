package passwordpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
)

func resetLocaleRequest(t *testing.T) password.ResetRequestRequest {
	t.Helper()
	id, _ := identity.NewCommandID()
	key, _ := identity.NewIdempotencyKey([]byte("synthetic-reset-locale-request-01"))
	caller := authorization.DecisionContext{PolicyRevision: 3, CorrelationID: string(id), Request: authorization.Request{Tenant: "reset-locale-tenant", Action: "identity.password.reset-request", Subject: authorization.Subject{ID: "reset-locale-actor", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.reset-request"}}}
	r := password.ResetRequestRequest{TenantID: "reset-locale-tenant", CommandID: id, Identifier: "person@example.test", CallbackURL: "https://identity.test/reset", IdempotencyKey: key, Caller: caller, Origin: "https://identity.test", Network: "192.0.2.1", Device: "synthetic-reset-locale"}
	if err := r.Validate(); err != nil {
		t.Fatal("invalid reset locale fixture", err)
	}
	return r
}

func TestResetRequestDeliveryLocalesBindEffectiveIntentAndPreserveLegacy(t *testing.T) {
	r := resetLocaleRequest(t)
	key := [32]byte{1}
	runtime := &resetRequestRuntime{profile: [32]byte{2}, config: ResetRequestConfig{Delivery: SignupDeliveryConfig{Locales: []string{"en", "fi"}}}}
	fields, err := runtime.intentFields(r, key)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := json.Marshal(struct {
		Profile                                       [32]byte
		Tenant                                        identity.TenantID
		Command                                       identity.CommandID
		Identifier, Callback, Origin, Network, Device string
	}{runtime.profile, r.TenantID, r.CommandID, string(r.Identifier), r.CallbackURL, r.Origin, r.Network, r.Device})
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-password-reset-request-input-v1\x00"))
	_, _ = mac.Write(legacy)
	expected := []identity.FeatureField{{Name: "request.intent", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(mac.Sum(nil))}}, {Name: "request.configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(runtime.profile[:])}}}
	if !reflect.DeepEqual(fields, expected) {
		t.Fatal("unselected request changed shipped keyed intent bytes")
	}
	r.DeliveryLocales = []string{}
	empty, err := runtime.intentFields(r, key)
	if err != nil || !reflect.DeepEqual(fields, empty) {
		t.Fatal("empty legacy selection changed keyed intent", err)
	}
	current, err := resetRequestDeliveryLocaleProfile(runtime.profile, runtime.config.Delivery)
	if err != nil || current != runtime.profile {
		t.Fatal("disabled locale policy changed legacy profile", err)
	}
	runtime.config.Delivery.RequestLocales = true
	current, err = resetRequestDeliveryLocaleProfile(runtime.profile, runtime.config.Delivery)
	if err != nil || current == runtime.profile {
		t.Fatal("enabled locale policy reused legacy profile", err)
	}
	runtime.profile = current
	defaultFields, err := runtime.intentFields(r, key)
	if err != nil {
		t.Fatal(err)
	}
	r.DeliveryLocales = []string{"en", "fi"}
	explicitDefault, err := runtime.intentFields(r, key)
	if err != nil || !reflect.DeepEqual(defaultFields, explicitDefault) {
		t.Fatal("same effective default chain changed keyed intent", err)
	}
	previous := defaultFields
	for _, locales := range [][]string{{"fi", "en"}, {"fi"}, {"en"}} {
		r.DeliveryLocales = locales
		selected, err := runtime.intentFields(r, key)
		if err != nil || reflect.DeepEqual(selected, defaultFields) || reflect.DeepEqual(selected, previous) {
			t.Fatal("different effective locale chain reused keyed intent", err)
		}
		previous = selected
	}
}

func TestResetRequestDeliveryLocaleValidationPrecedesRecipientCustody(t *testing.T) {
	r := resetLocaleRequest(t)
	for _, enabled := range []bool{false, true} {
		service := &ResetService{config: func() ResetConfig { return ResetConfig{Repository: Config{MaximumDuration: time.Second}} }, request: &resetRequestRuntime{config: ResetRequestConfig{Delivery: SignupDeliveryConfig{RequestLocales: enabled, Locales: []string{"en", "fi"}}}}}
		invalid := [][]string{{"de"}, {"FI"}, {"fi", "fi"}, {"fi;q=0"}}
		if !enabled {
			invalid = append(invalid, []string{"fi"})
		}
		for _, locales := range invalid {
			r.DeliveryLocales = locales
			if _, err := service.ResetRequest(context.Background(), r); err != password.ErrPasswordWork {
				t.Fatal("invalid selection reached recipient, risk or request-key custody", err)
			}
		}
	}
}

func TestResetRequestDeliveryLocaleGenerationIsInvocationLocal(t *testing.T) {
	configured := []string{"en", "fi"}
	runtime := &resetRequestRuntime{config: ResetRequestConfig{Delivery: SignupDeliveryConfig{RequestLocales: true, Locales: slices.Clone(configured)}}, delivery: resetRequestDeliveryPreparation{locales: slices.Clone(configured)}}
	locales := []string{"fi"}
	selected := runtime.deliveryForRequest(locales)
	if !slices.Equal(selected.locales, []string{"fi"}) {
		t.Fatal("generation did not select the effective request chain")
	}
	locales[0] = "en"
	selected.locales[0] = "sv"
	defaults := runtime.deliveryForRequest(nil)
	defaults.locales[0] = "sv"
	if !slices.Equal(runtime.delivery.locales, configured) || !slices.Equal(runtime.config.Delivery.Locales, configured) {
		t.Fatal("request generation mutated configured delivery or another invocation")
	}
}

package magiclinkpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
)

func localeRequest(t *testing.T) magiclink.RequestRequest {
	t.Helper()
	id, _ := identity.NewCommandID()
	flow, _ := identity.NewPreAuthTransactionID()
	key, _ := identity.NewIdempotencyKey([]byte("synthetic-magiclink-locale-request"))
	r := magiclink.RequestRequest{TenantID: "tenant", CommandID: id, Email: "person@example.test", Intent: magiclink.SignInOnly, Callback: "https://app.test/login", IdempotencyKey: key, PreAuthID: flow, Cookie: auth.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"), Caller: authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: "tenant", Action: "identity.magic-link.request", Subject: authorization.Subject{ID: "ingress", Kind: authorization.SubjectServiceAccount}}}, Origin: "https://app.test", Network: "192.0.2.1"}
	if err := r.Validate(); err != nil {
		t.Fatal("invalid locale fixture", err)
	}
	return r
}

func TestRequestDeliveryLocalePolicyAndSelection(t *testing.T) {
	legacy := RequestDeliveryConfig{Locales: []string{"en", "fi"}}
	if err := validateRequestDeliveryLocalePolicy(legacy); err != nil {
		t.Fatal("disabled policy changed legacy configuration", err)
	}
	if _, err := selectRequestDeliveryLocales([]string{"fi"}, legacy); err == nil {
		t.Fatal("disabled policy accepted caller selection")
	}
	selected := legacy
	selected.RequestLocales = true
	for _, locales := range [][]string{nil, {}, {"fi"}, {"en", "fi"}, {"fi", "en"}} {
		got, err := selectRequestDeliveryLocales(locales, selected)
		want := locales
		if len(want) == 0 {
			want = selected.Locales
		}
		if err != nil || !slices.Equal(got, want) {
			t.Fatal("configured subset/order was not preserved", err)
		}
	}
	for _, locales := range [][]string{{"de"}, {"FI"}, {"fi", "fi"}, {"fi;q=1"}, {""}, {strings.Repeat("a", 36)}, {"en", "fi", "sv", "da", "de", "fr", "es", "it", "pt"}} {
		if _, err := selectRequestDeliveryLocales(locales, selected); err == nil {
			t.Fatal("unconfigured or unbounded selection admitted")
		}
	}
	for _, locales := range [][]string{nil, {"FI"}, {"en_US"}, {"iw"}, {"fi", "fi"}, {strings.Repeat("a", 36)}, {"en", "fi", "sv", "da", "de", "fr", "es", "it", "pt"}} {
		if validateRequestDeliveryLocalePolicy(RequestDeliveryConfig{RequestLocales: true, Locales: locales}) == nil {
			t.Fatal("noncanonical or unbounded selected configuration admitted")
		}
	}
	if err := validateRequestDeliveryLocalePolicy(RequestDeliveryConfig{RequestLocales: true, Locales: []string{"en", "fi", "zh-Hant-TW"}}); err != nil {
		t.Fatal("canonical selected configuration denied", err)
	}
}

func TestRequestDeliveryLocalesBindEffectiveIntentAndPreserveLegacy(t *testing.T) {
	r := localeRequest(t)
	c := RequestConfig{IntentKey: [32]byte{1}, Delivery: RequestDeliveryConfig{Locales: []string{"en", "fi"}}}
	s := &RequestService{configuration: [32]byte{2}, config: func() RequestConfig { return c }}
	fields, err := s.intentFields(r, c.Delivery.Locales)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := json.Marshal(struct {
		Profile                                          [32]byte
		Tenant                                           identity.TenantID
		Command                                          identity.CommandID
		Flow                                             identity.PreAuthTransactionID
		Email, Callback, Cookie, Origin, Network, Device string
		Intent                                           magiclink.Intent
	}{s.configuration, r.TenantID, r.CommandID, r.PreAuthID, string(r.Email), r.Callback, r.Cookie.Token(), r.Origin, r.Network, r.Device, r.Intent})
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, c.IntentKey[:])
	_, _ = mac.Write([]byte("identity-magic-link-request-input-v1\x00"))
	_, _ = mac.Write(legacy)
	want := []identity.FeatureField{{Name: "request.intent", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(mac.Sum(nil))}}, {Name: "request.configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(s.configuration[:])}}}
	if !reflect.DeepEqual(fields, want) {
		t.Fatal("disabled mode changed legacy keyed intent bytes")
	}
	profile, err := requestDeliveryLocaleProfile(s.configuration, c.Delivery)
	if err != nil || profile != s.configuration {
		t.Fatal("disabled mode changed legacy profile", err)
	}
	c.Delivery.RequestLocales = true
	profile, err = requestDeliveryLocaleProfile(s.configuration, c.Delivery)
	if err != nil || profile == s.configuration {
		t.Fatal("enabled mode did not bind separate locale policy", err)
	}
	selectFields := func(locales []string) []identity.FeatureField {
		t.Helper()
		effective, err := selectRequestDeliveryLocales(locales, c.Delivery)
		if err != nil {
			t.Fatal(err)
		}
		selected, err := s.intentFields(r, effective)
		if err != nil {
			t.Fatal(err)
		}
		return selected
	}
	defaults := selectFields(nil)
	if s.configuration != ([32]byte{2}) || !reflect.DeepEqual(defaults[1], fields[1]) || reflect.DeepEqual(defaults, fields) {
		t.Fatal("display policy changed credential configuration or reused legacy intent")
	}
	if !reflect.DeepEqual(defaults, selectFields([]string{})) || !reflect.DeepEqual(defaults, selectFields([]string{"en", "fi"})) {
		t.Fatal("same effective default chain changed keyed intent")
	}
	seen := [][]identity.FeatureField{defaults}
	for _, locales := range [][]string{{"fi"}, {"en"}, {"fi", "en"}} {
		selected := selectFields(locales)
		for _, prior := range seen {
			if reflect.DeepEqual(selected, prior) {
				t.Fatal("different effective chain reused keyed intent")
			}
		}
		seen = append(seen, selected)
	}
}

func TestRequestDeliveryLocaleSelectionIsInvocationLocal(t *testing.T) {
	configured := []string{"en", "fi"}
	c := RequestDeliveryConfig{RequestLocales: true, Locales: slices.Clone(configured)}
	locales := []string{"fi"}
	selected, err := selectRequestDeliveryLocales(locales, c)
	if err != nil {
		t.Fatal(err)
	}
	locales[0] = "en"
	if !slices.Equal(selected, []string{"fi"}) {
		t.Fatal("selection borrowed caller storage")
	}
	selected[0] = "sv"
	defaults, err := selectRequestDeliveryLocales(nil, c)
	if err != nil {
		t.Fatal(err)
	}
	defaults[0] = "sv"
	if !slices.Equal(c.Locales, configured) {
		t.Fatal("selection mutated frozen defaults or another invocation")
	}
}

func TestRequestDeliveryLocalesDoNotChangeCredentialScope(t *testing.T) {
	p, selection := signedRequestScopeFixture(t)
	c := p.service.config()
	c.Delivery.Locales = []string{"en", "fi"}
	p.service.config = func() RequestConfig { return c }
	original, err := p.payload(selection)
	if err != nil {
		t.Fatal(err)
	}
	c.Delivery.RequestLocales = true
	for _, locales := range [][]string{{"fi"}, {"en"}, {"fi", "en"}} {
		p.request.DeliveryLocales = locales
		selected, err := p.payload(selection)
		if err != nil || !reflect.DeepEqual(selected, original) {
			t.Fatal("display language changed issued scope, lifetime or supersession", err)
		}
	}
}

func TestRequestDeliveryLocaleValidationPrecedesRecipientCustody(t *testing.T) {
	r := localeRequest(t)
	for _, enabled := range []bool{false, true} {
		s := &RequestService{config: func() RequestConfig {
			return RequestConfig{MaximumDuration: time.Second, Delivery: RequestDeliveryConfig{RequestLocales: enabled, Locales: []string{"en", "fi"}}}
		}}
		invalid := [][]string{{"de"}, {"FI"}, {"fi", "fi"}}
		if !enabled {
			invalid = append(invalid, []string{"fi"})
		}
		for _, locales := range invalid {
			r.DeliveryLocales = locales
			_, err := s.Request(context.Background(), r)
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
				t.Fatal("invalid locale selection reached recipient or request-key custody", err)
			}
		}
	}
}

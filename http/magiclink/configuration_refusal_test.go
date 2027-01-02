package magiclinkhttp_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/session"
)

// Every incomplete or unsafe request configuration refuses construction
// before any handler exists.
func TestRequestConfigurationRefusesUnsafeComposition(t *testing.T) {
	for name, change := range map[string]func(*magiclinkhttp.RequestConfig){
		"no service":          func(c *magiclinkhttp.RequestConfig) { c.Service = nil },
		"no rate":             func(c *magiclinkhttp.RequestConfig) { c.Rate = nil },
		"no clock":            func(c *magiclinkhttp.RequestConfig) { c.Now = nil },
		"short duration":      func(c *magiclinkhttp.RequestConfig) { c.MaximumDuration = time.Microsecond },
		"long duration":       func(c *magiclinkhttp.RequestConfig) { c.MaximumDuration = 31 * time.Second },
		"no policy":           func(c *magiclinkhttp.RequestConfig) { c.PolicyRevision = 0 },
		"plain callback":      func(c *magiclinkhttp.RequestConfig) { c.CallbackURL = "http://app.example/return" },
		"callback fragment":   func(c *magiclinkhttp.RequestConfig) { c.CallbackURL += "#x" },
		"callback userinfo":   func(c *magiclinkhttp.RequestConfig) { c.CallbackURL = "https://user@app.example/return" },
		"callback space":      func(c *magiclinkhttp.RequestConfig) { c.CallbackURL = "https://app.example/re turn" },
		"zero network":        func(c *magiclinkhttp.RequestConfig) { c.Network = identityhttp.NetworkConfig{} },
		"zero device":         func(c *magiclinkhttp.RequestConfig) { c.Device = session.BrowserDeviceConfig{} },
		"no actor":            func(c *magiclinkhttp.RequestConfig) { c.ActorID = "" },
		"overlong actor":      func(c *magiclinkhttp.RequestConfig) { c.ActorID = identity.ActorID(strings.Repeat("a", 129)) },
		"actor space":         func(c *magiclinkhttp.RequestConfig) { c.ActorID = "public ingress" },
		"actor control":       func(c *magiclinkhttp.RequestConfig) { c.ActorID = "ingress\u0085" },
		"actor non-ASCII":     func(c *magiclinkhttp.RequestConfig) { c.ActorID = "ingréss" },
		"actor invalid UTF-8": func(c *magiclinkhttp.RequestConfig) { c.ActorID = "ingress\xff" },
		"no delivery locale": func(c *magiclinkhttp.RequestConfig) {
			c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{DefaultLocale: "en"}
		},
		"nine locales": func(c *magiclinkhttp.RequestConfig) { c.DeliveryLocale = locales(9) },
		"oversized locale": func(c *magiclinkhttp.RequestConfig) {
			c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{SupportedLocales: []string{strings.Repeat("a", 36)}, DefaultLocale: "en"}
		},
		"default not offered": func(c *magiclinkhttp.RequestConfig) {
			c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{SupportedLocales: []string{"fi"}, DefaultLocale: "en"}
		},
		"empty localization": func(c *magiclinkhttp.RequestConfig) { c.Localization = &magiclinkhttp.RequestLocalizationConfig{} },
		"incomplete catalog": func(c *magiclinkhttp.RequestConfig) { c.Localization = partialRequestCatalog(t) },
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := fixture(t)
			change(&c)
			if h, err := magiclinkhttp.NewRequestHandler(c); h != nil || err == nil {
				t.Fatal("unsafe request configuration constructed")
			}
			if f, err := magiclinkhttp.NewFeature(magiclinkhttp.FeatureConfig{Request: &c}); err == nil || f.ID() != "" {
				t.Fatal("unsafe request configuration constructed a feature")
			}
		})
	}
}

// Every incomplete or unsafe consume configuration refuses construction.
func TestConsumeConfigurationRefusesUnsafeComposition(t *testing.T) {
	for name, change := range map[string]func(*magiclinkhttp.ConsumeConfig){
		"no service":          func(c *magiclinkhttp.ConsumeConfig) { c.Service = nil },
		"no clock":            func(c *magiclinkhttp.ConsumeConfig) { c.Now = nil },
		"no policy":           func(c *magiclinkhttp.ConsumeConfig) { c.PolicyRevision = 0 },
		"short duration":      func(c *magiclinkhttp.ConsumeConfig) { c.MaximumDuration = time.Microsecond },
		"long duration":       func(c *magiclinkhttp.ConsumeConfig) { c.MaximumDuration = 31 * time.Second },
		"no audience":         func(c *magiclinkhttp.ConsumeConfig) { c.Audience = "" },
		"audience control":    func(c *magiclinkhttp.ConsumeConfig) { c.Audience = "identity\n" },
		"plain callback":      func(c *magiclinkhttp.ConsumeConfig) { c.CallbackURL = "http://app.example/return" },
		"opaque callback":     func(c *magiclinkhttp.ConsumeConfig) { c.CallbackURL = "https:app.example" },
		"zero cookie":         func(c *magiclinkhttp.ConsumeConfig) { c.SessionCookie = session.CookiePolicy{} },
		"flow cookie":         func(c *magiclinkhttp.ConsumeConfig) { c.SessionCookie = flowCookie(t) },
		"zero network":        func(c *magiclinkhttp.ConsumeConfig) { c.Network = identityhttp.NetworkConfig{} },
		"zero device":         func(c *magiclinkhttp.ConsumeConfig) { c.Device = session.BrowserDeviceConfig{} },
		"no actor":            func(c *magiclinkhttp.ConsumeConfig) { c.ActorID = "" },
		"overlong actor":      func(c *magiclinkhttp.ConsumeConfig) { c.ActorID = identity.ActorID(strings.Repeat("a", 129)) },
		"actor space":         func(c *magiclinkhttp.ConsumeConfig) { c.ActorID = "public ingress" },
		"actor control":       func(c *magiclinkhttp.ConsumeConfig) { c.ActorID = "ingress\u0085" },
		"actor non-ASCII":     func(c *magiclinkhttp.ConsumeConfig) { c.ActorID = "ingréss" },
		"actor invalid UTF-8": func(c *magiclinkhttp.ConsumeConfig) { c.ActorID = "ingress\xff" },
		"bad proof limits":    func(c *magiclinkhttp.ConsumeConfig) { c.ProofLimits = capability.Limits{MaxTokenBytes: 1} },
		"empty localization":  func(c *magiclinkhttp.ConsumeConfig) { c.Localization = &magiclinkhttp.ConsumeLocalizationConfig{} },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _ := consumeFixture(t)
			change(&c)
			if h, err := magiclinkhttp.NewConsumeHandler(c); h != nil || err == nil {
				t.Fatal("unsafe consume configuration constructed")
			}
			if f, err := magiclinkhttp.NewFeature(magiclinkhttp.FeatureConfig{Consume: &c}); err == nil || f.ID() != "" {
				t.Fatal("unsafe consume configuration constructed a feature")
			}
		})
	}
}

// The longest actor ID the native request and consume accept, 128 printable
// ASCII bytes, constructs both handlers.
func TestConfigurationAcceptsActorAtBound(t *testing.T) {
	actor := identity.ActorID(strings.Repeat("a", 128))
	rc, _ := fixture(t)
	rc.ActorID = actor
	if h, err := magiclinkhttp.NewRequestHandler(rc); h == nil || err != nil {
		t.Fatalf("request handler at the actor bound: %v", err)
	}
	cc, _, _ := consumeFixture(t)
	cc.ActorID = actor
	if h, err := magiclinkhttp.NewConsumeHandler(cc); h == nil || err != nil {
		t.Fatalf("consume handler at the actor bound: %v", err)
	}
}

func locales(n int) *magiclinkhttp.RequestDeliveryLocaleConfig {
	c := &magiclinkhttp.RequestDeliveryLocaleConfig{DefaultLocale: "en"}
	for i := range n {
		c.SupportedLocales = append(c.SupportedLocales, fmt.Sprintf("x-l%d", i))
	}
	c.SupportedLocales[0] = "en"
	return c
}

func partialRequestCatalog(t *testing.T) *magiclinkhttp.RequestLocalizationConfig {
	t.Helper()
	catalog, err := i18n.NewCatalog("en", []i18n.Message{{ID: "identity.magic-link.request.denied", Template: "denied"}})
	if err != nil {
		t.Fatal(err)
	}
	return &magiclinkhttp.RequestLocalizationConfig{DefaultLocale: "en", Catalogs: []i18n.Catalog{catalog}}
}

func flowCookie(t *testing.T) session.CookiePolicy {
	t.Helper()
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	return cookie
}

type redactedConfig interface {
	json.Marshaler
	MarshalText() ([]byte, error)
}

// Borrowed runtime configuration and catalogs never leave through fmt, JSON,
// text or slog.
func TestConfigurationRedactsEveryChannel(t *testing.T) {
	request, _ := fixture(t)
	consume, _, _ := consumeFixture(t)
	for _, tc := range []struct {
		value redactedConfig
		text  string
		log   bool
	}{
		{request, "magiclinkhttp.RequestConfig(redacted)", true},
		{consume, "magiclinkhttp.ConsumeConfig(redacted)", true},
		{magiclinkhttp.FeatureConfig{Request: &request, Consume: &consume}, "magiclinkhttp.FeatureConfig(redacted)", true},
		{magiclinkhttp.ConsumeLocalizationConfig{DefaultLocale: "en"}, "magiclinkhttp.ConsumeLocalizationConfig(redacted)", true},
		{magiclinkhttp.RequestLocalizationConfig{DefaultLocale: "en"}, "magiclinkhttp.RequestLocalizationConfig(redacted)", false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
				if got := fmt.Sprintf(verb, tc.value); got != tc.text {
					t.Fatalf("%s = %q, want %q", verb, got, tc.text)
				}
			}
			if out, err := tc.value.MarshalJSON(); out != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("JSON export not denied", err)
			}
			if out, err := tc.value.MarshalText(); out != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("text export not denied", err)
			}
			if !tc.log {
				return
			}
			var buffer bytes.Buffer
			slog.New(slog.NewTextHandler(&buffer, nil)).Info("diagnostic", "value", tc.value)
			if !strings.Contains(buffer.String(), tc.text) || strings.Contains(buffer.String(), "example") {
				t.Fatal("structured log disclosed configuration", buffer.String())
			}
		})
	}
}

func operationDefinition(t *testing.T, feature identityhttp.Feature) map[string]any {
	t.Helper()
	operations := feature.Operations()
	if len(operations) != 1 || operations[0].Wire == nil {
		t.Fatal("feature has no single documented operation")
	}
	var definition map[string]any
	if err := json.Unmarshal(operations[0].Wire.Definition, &definition); err != nil {
		t.Fatal(err)
	}
	return definition
}

// A consume feature with MFA continuation documents its challenge arm, and
// with localization every error status documents Content-Language and Vary.
func TestConsumeWireDocumentsChallengeAndLocalization(t *testing.T) {
	c, _, _ := consumeFixture(t)
	c.MFAContinuation = true
	c.Localization = consumeErrorLocalization(t)
	feature, err := magiclinkhttp.NewFeature(magiclinkhttp.FeatureConfig{Consume: &c})
	if err != nil {
		t.Fatal(err)
	}
	definition := operationDefinition(t, feature)
	responses := definition["responses"].(map[string]any)
	success, _ := json.Marshal(responses["200"])
	if !strings.Contains(string(success), `"challengeRequired"`) || !strings.Contains(string(success), `"X-MFA-Token"`) {
		t.Fatal("the challenge arm is not documented", string(success))
	}
	for _, status := range []string{"202", "400", "403", "404", "405", "409", "410", "421", "429", "503"} {
		headers, _ := responses[status].(map[string]any)["headers"].(map[string]any)
		if headers["Content-Language"] == nil || headers["Vary"] == nil {
			t.Fatal("a localized error status lacks its language headers", status)
		}
	}
	parameters, _ := json.Marshal(definition["parameters"])
	if !strings.Contains(string(parameters), `"Accept-Language"`) {
		t.Fatal("localized consume does not document Accept-Language")
	}
}

// A request with both template and error-text languages documents both uses
// of Accept-Language.
func TestRequestWireDocumentsBothLanguageUses(t *testing.T) {
	c, _ := fixture(t)
	c.DeliveryLocale = &magiclinkhttp.RequestDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi"}, DefaultLocale: "en"}
	localization := requestErrorLocalization(t)
	c.Localization = &localization
	feature, err := magiclinkhttp.NewFeature(magiclinkhttp.FeatureConfig{Request: &c})
	if err != nil {
		t.Fatal(err)
	}
	parameters, _ := json.Marshal(operationDefinition(t, feature)["parameters"])
	if !strings.Contains(string(parameters), "public Request error text") || !strings.Contains(string(parameters), "Also selects independently configured email templates") {
		t.Fatal("Accept-Language does not document both uses", string(parameters))
	}
}

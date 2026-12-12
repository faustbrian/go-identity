package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

const providerRegisterOIDCDiscoveryBody = `{"mode":"discovery","domains":["one.example","two.example"],"mapping":{"version":2,"subjectClaim":"sub","emailClaim":"email"}}`

// These owners delimit transport from the real native registration/recovery
// owner. Per-request dispatch is not proof of fetch-once or durable effects.
type providerRegisterOIDCDiscoveryTestOwner struct {
	calls   int
	browser ProviderRegisterOIDCBrowser
	request ProviderRegisterOIDCDiscoveryRequest
	result  sso.ProviderRegisterOidcResult
	err     error
	after   func(context.Context)
}

func (owner *providerRegisterOIDCDiscoveryTestOwner) RegisterDiscoveredOIDCProvider(ctx context.Context, browser ProviderRegisterOIDCBrowser, request ProviderRegisterOIDCDiscoveryRequest) (sso.ProviderRegisterOidcResult, error) {
	owner.calls++
	owner.browser, owner.request = browser, request
	owner.request.Domains = slices.Clone(request.Domains)
	if owner.after != nil {
		owner.after(ctx)
	}
	return owner.result, owner.err
}

type providerRegisterOIDCDiscoveryTestRate struct {
	providerRegisterOIDCTestRate
	calls int
}

func (rate *providerRegisterOIDCDiscoveryTestRate) AdmitProviderRegisterOIDC(ctx context.Context, facts identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	rate.calls++
	return rate.providerRegisterOIDCTestRate.AdmitProviderRegisterOIDC(ctx, facts, operation, user)
}

func providerRegisterOIDCDiscoveryFixture(t *testing.T) (ProviderRegisterOIDCConfig, *providerRegisterOIDCTestOwner, *providerRegisterOIDCDiscoveryTestOwner, *providerRegisterOIDCDiscoveryTestRate, func(string) *http.Request) {
	t.Helper()
	config, static, _, request := providerRegisterOIDCFixture(t)
	discovery := &providerRegisterOIDCDiscoveryTestOwner{result: static.result}
	rate := &providerRegisterOIDCDiscoveryTestRate{}
	config.AdminRate = rate
	return config, static, discovery, rate, request
}

func providerRegisterOIDCDiscoveryRouter(t *testing.T, config ProviderRegisterOIDCConfig, discovery ProviderRegisterOIDCDiscoveryOwner) (http.Handler, identityhttp.OpenAPIDocument, identityhttp.Feature) {
	t.Helper()
	feature, err := NewProviderRegisterOIDCFeatureWithDiscovery(config, discovery)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: config.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, operations, nil)
	if err != nil {
		t.Fatal(err)
	}
	return handler, document, feature
}

func TestProviderRegisterOIDCDiscoveryHTTPDispatchPreservesOriginalBrowserAndSafeResult(t *testing.T) {
	config, static, discovery, rate, request := providerRegisterOIDCDiscoveryFixture(t)
	handler, _, _ := providerRegisterOIDCDiscoveryRouter(t, config, discovery)
	var first string
	for index := range 2 {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request(providerRegisterOIDCDiscoveryBody))
		if recorder.Code != http.StatusOK {
			t.Fatalf("discovered dispatch status=%d body=%s", recorder.Code, recorder.Body.String())
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(recorder.Body.Bytes(), &result) != nil || len(result) != 6 || string(result["providerID"]) != `"configured-provider"` || string(result["version"]) != "1" || string(result["enabled"]) != "false" || string(result["mappingVersion"]) != "2" || string(result["verificationRequirementCount"]) != "2" {
			t.Fatal("discovery did not return the same bounded disabled v1 projection")
		}
		var completion map[string]any
		if json.Unmarshal(result["completion"], &completion) != nil || len(completion) != 2 || completion["outcome"] != "committed" || completion["commandID"] == "" {
			t.Fatal("discovery disclosed a noncanonical completion")
		}
		if first != "" && recorder.Body.String() != first {
			t.Fatal("same-key HTTP retry changed the owner's stable safe result")
		}
		first = recorder.Body.String()
		if recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("Set-Cookie") != "" || strings.Contains(first, "configured-organization") || strings.Contains(first, "one.example") || strings.Contains(first, "discovery") {
			t.Fatal("discovered HTTP result disclosed configuration or issued browser authority")
		}
		if discovery.calls != index+1 || rate.calls != index+1 || static.calls != 0 {
			t.Fatal("one request did not dispatch exactly once through the shared quota and discovered owner")
		}
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-register-oidc"))
	wantKey, _ := key.Digest([32]byte{1})
	gotKey, _ := discovery.request.Key.Digest([32]byte{1})
	mapping, err := discovery.request.Mapping.Spec()
	if err != nil || mapping.Version != 2 || mapping.SubjectClaim != "sub" || mapping.EmailClaim != "email" || !slices.Equal(discovery.request.Domains, []string{"one.example", "two.example"}) || gotKey != wantKey {
		t.Fatal("discovered dispatch changed original key, domains or typed mapping", err)
	}
	if discovery.browser.TenantID != testTenant || discovery.browser.Network.String() != "192.0.2.17" || discovery.browser.Cookie.Token() == "" || discovery.browser.CSRF == (session.CSRFToken{}) || rate.operation != providerRegisterOIDCOperation || rate.user != "directory-owner" {
		t.Fatal("discovery lost exact mapped browser custody or current canonical quota identity")
	}
}

func TestProviderRegisterOIDCDiscoveryHTTPIsOptInAndPreservesStaticDispatch(t *testing.T) {
	config, static, discovery, rate, request := providerRegisterOIDCDiscoveryFixture(t)
	legacy, _ := providerRegisterOIDCRouter(t, config)
	recorder := httptest.NewRecorder()
	legacy.ServeHTTP(recorder, request(providerRegisterOIDCDiscoveryBody))
	if recorder.Code != http.StatusBadRequest || static.calls != 0 || discovery.calls != 0 || rate.calls != 0 {
		t.Fatal("legacy static constructor admitted discovery or consumed administrative quota")
	}
	selected, _, _ := providerRegisterOIDCDiscoveryRouter(t, config, discovery)
	recorder = httptest.NewRecorder()
	selected.ServeHTTP(recorder, request(providerRegisterOIDCBody))
	if recorder.Code != http.StatusOK || static.calls != 1 || discovery.calls != 0 || rate.calls != 1 {
		t.Fatal("opt-in discovery constructor changed existing static-body dispatch")
	}
	if static.request.Issuer != "https://idp.example" {
		t.Fatal("existing static input lost its exact issuer")
	}
	metadata, err := static.request.StaticMetadata.Spec()
	if err != nil || metadata.AuthorizationEndpoint != "https://idp.example/authorize" || metadata.TokenEndpoint != "https://idp.example/token" || metadata.JWKSURI != "https://idp.example/keys" {
		t.Fatal("existing static input lost its exact endpoint configuration", err)
	}
	for _, owner := range []ProviderRegisterOIDCDiscoveryOwner{nil, (*providerRegisterOIDCDiscoveryTestOwner)(nil)} {
		if _, err := NewProviderRegisterOIDCFeatureWithDiscovery(config, owner); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("opt-in discovery accepted an absent native owner", err)
		}
	}
}

func TestProviderRegisterOIDCDiscoveryHTTPRejectsMixedAndUnconfiguredSelectors(t *testing.T) {
	for name, addition := range map[string]string{
		"issuer":          `"issuer":"https://other.example",`,
		"source":          `"source":"https://other.example/config",`,
		"URL":             `"url":"https://other.example/config",`,
		"discoveryURL":    `"discoveryURL":"https://other.example/config",`,
		"provider":        `"providerID":"other",`,
		"endpoint":        `"authorizationEndpoint":"https://other.example/authorize",`,
		"static metadata": `"staticMetadata":{"issuer":"https://other.example"},`,
		"organization":    `"organizationID":"other",`,
		"command":         `"commandID":"other",`,
		"credential":      `"clientSecret":"unsupported",`,
		"activation":      `"enabled":true,`,
	} {
		t.Run(name, func(t *testing.T) {
			config, static, discovery, rate, request := providerRegisterOIDCDiscoveryFixture(t)
			handler, _, _ := providerRegisterOIDCDiscoveryRouter(t, config, discovery)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request("{"+addition+providerRegisterOIDCDiscoveryBody[1:]))
			if recorder.Code != http.StatusBadRequest || discovery.calls != 0 || static.calls != 0 || rate.calls != 0 {
				t.Fatal("closed discovery input accepted an unconfigured selector or mixed profile", recorder.Code)
			}
		})
	}
	for name, body := range map[string]string{
		"missing mode":        strings.Replace(providerRegisterOIDCDiscoveryBody, `"mode":"discovery",`, "", 1),
		"unknown mode":        strings.Replace(providerRegisterOIDCDiscoveryBody, `"discovery"`, `"static"`, 1),
		"null mode":           strings.Replace(providerRegisterOIDCDiscoveryBody, `"discovery"`, `null`, 1),
		"duplicate mode":      strings.Replace(providerRegisterOIDCDiscoveryBody, `"mode":"discovery"`, `"mode":"discovery","mode":"discovery"`, 1),
		"empty domains":       strings.Replace(providerRegisterOIDCDiscoveryBody, `["one.example","two.example"]`, `[]`, 1),
		"duplicate domains":   strings.Replace(providerRegisterOIDCDiscoveryBody, `"two.example"`, `"one.example"`, 1),
		"noncanonical domain": strings.Replace(providerRegisterOIDCDiscoveryBody, `"one.example"`, `"One.Example"`, 1),
		"unsupported mapping": strings.Replace(providerRegisterOIDCDiscoveryBody, `"subjectClaim":"sub"`, `"subjectClaim":"sub","roleClaim":"roles"`, 1),
		"zero mapping":        strings.Replace(providerRegisterOIDCDiscoveryBody, `"version":2`, `"version":0`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			config, static, discovery, rate, request := providerRegisterOIDCDiscoveryFixture(t)
			handler, _, _ := providerRegisterOIDCDiscoveryRouter(t, config, discovery)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request(body))
			if recorder.Code != http.StatusBadRequest || discovery.calls != 0 || static.calls != 0 || rate.calls != 0 {
				t.Fatal("invalid discovery selection entered quota or a native owner", recorder.Code)
			}
		})
	}
}

func TestProviderRegisterOIDCDiscoveryHTTPRequiresOriginalBrowserCustodyBeforeQuota(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"missing key", func(request *http.Request) { request.Header.Del("Idempotency-Key") }, 400},
		{"missing cookie", func(request *http.Request) { request.Header.Del("Cookie") }, 403},
		{"missing CSRF", func(request *http.Request) { request.Header.Del("X-CSRF-Token") }, 403},
		{"missing origin", func(request *http.Request) { request.Header.Del("Origin") }, 403},
		{"other origin", func(request *http.Request) { request.Header.Set("Origin", "https://other.example") }, 403},
		{"mixed bearer", func(request *http.Request) { request.Header.Set("Authorization", "Bearer unsupported") }, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, static, discovery, rate, request := providerRegisterOIDCDiscoveryFixture(t)
			handler, _, _ := providerRegisterOIDCDiscoveryRouter(t, config, discovery)
			input := request(providerRegisterOIDCDiscoveryBody)
			test.change(input)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, input)
			if recorder.Code != test.status || rate.calls != 0 || static.calls != 0 || discovery.calls != 0 {
				t.Fatal("unconfirmed original browser custody reached shared quota or native registration", recorder.Code)
			}
		})
	}
}

func TestProviderRegisterOIDCDiscoveryHTTPSuppressesDeniedUnavailableAndInvalidResults(t *testing.T) {
	for _, test := range []struct {
		name       string
		change     func(*providerRegisterOIDCDiscoveryTestOwner, *providerRegisterOIDCDiscoveryTestRate)
		status     int
		ownerCalls int
	}{
		{"quota", func(_ *providerRegisterOIDCDiscoveryTestOwner, rate *providerRegisterOIDCDiscoveryTestRate) {
			rate.err = identityhttp.ErrRateLimited
			rate.retry = 2 * time.Second
		}, 429, 0},
		{"quota unavailable", func(_ *providerRegisterOIDCDiscoveryTestOwner, rate *providerRegisterOIDCDiscoveryTestRate) {
			rate.err = errors.New("synthetic private detail")
		}, 503, 0},
		{"forbidden", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.err = sso.ErrForbidden
		}, 403, 1},
		{"conflict", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.err = sso.ErrConflict
		}, 409, 1},
		{"unavailable", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.err = errors.New("synthetic private detail")
		}, 503, 1},
		{"unknown", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.result.Completion.Outcome = identity.CommitOutcomeUnknown
		}, 503, 1},
		{"wrong organization", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.result.Provider.OrganizationID = "other"
		}, 503, 1},
		{"enabled", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.result.Provider.Enabled = true
		}, 503, 1},
		{"verified domain", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.result.Provider.VerifiedDomains = []string{"one.example"}
		}, 503, 1},
		{"mapping drift", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.result.Provider.MappingVersion = 3
		}, 503, 1},
		{"pending count drift", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.result.VerificationRequirementCount = 1
		}, 503, 1},
		{"foreign actor", func(owner *providerRegisterOIDCDiscoveryTestOwner, _ *providerRegisterOIDCDiscoveryTestRate) {
			owner.result.Completion.Binding.ActorID = "other"
		}, 503, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			config, static, discovery, rate, request := providerRegisterOIDCDiscoveryFixture(t)
			test.change(discovery, rate)
			handler, _, _ := providerRegisterOIDCDiscoveryRouter(t, config, discovery)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request(providerRegisterOIDCDiscoveryBody))
			if recorder.Code != test.status || rate.calls != 1 || discovery.calls != test.ownerCalls || static.calls != 0 || strings.Contains(recorder.Body.String(), "configured-provider") || strings.Contains(recorder.Body.String(), "private") {
				t.Fatal("failed discovery admission/result disclosed success or repeated dispatch", recorder.Code)
			}
			if test.status == 429 && recorder.Header().Get("Retry-After") != "2" {
				t.Fatal("discovery lost canonical quota retry delay")
			}
		})
	}
}

func TestProviderRegisterOIDCDiscoveryHTTPRechecksCurrentSessionAndCancellation(t *testing.T) {
	for _, phase := range []string{"before owner", "after owner", "canceled"} {
		t.Run(phase, func(t *testing.T) {
			config, static, discovery, rate, request := providerRegisterOIDCDiscoveryFixture(t)
			now := config.Now()
			config.Now = func() time.Time { return now }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if phase == "before owner" {
				now = now.Add(30 * time.Second)
			}
			discovery.after = func(call context.Context) {
				deadline, ok := call.Deadline()
				if !ok || time.Until(deadline) > config.MaximumDuration {
					t.Fatal("discovery owner call has no bounded transport deadline")
				}
				if phase == "after owner" {
					now = now.Add(30 * time.Second)
				}
				if phase == "canceled" {
					cancel()
				}
			}
			handler, _, _ := providerRegisterOIDCDiscoveryRouter(t, config, discovery)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request(providerRegisterOIDCDiscoveryBody).WithContext(ctx))
			status, calls := 503, 1
			if phase == "before owner" {
				status, calls = 403, 0
			}
			if recorder.Code != status || discovery.calls != calls || rate.calls != calls || static.calls != 0 || strings.Contains(recorder.Body.String(), "configured-provider") {
				t.Fatal("expired/canceled discovery disclosed result or entered work without current authority", recorder.Code)
			}
		})
	}
}

func TestProviderRegisterOIDCDiscoveryHTTPSelectedWireDescribesOnlyClosedSupportedProfiles(t *testing.T) {
	config, _, discovery, _, _ := providerRegisterOIDCDiscoveryFixture(t)
	_, document, feature := providerRegisterOIDCDiscoveryRouter(t, config, discovery)
	legacy, err := NewProviderRegisterOIDCFeature(config)
	if err != nil {
		t.Fatal(err)
	}
	ops, staticOps := feature.Operations(), legacy.Operations()
	if len(ops) != 1 || len(staticOps) != 1 || ops[0].Route.Path != providerRegisterOIDCPath || ops[0].Record.Idempotency != "keyed" || ops[0].Record.RatePolicy != "rate.admin" {
		t.Fatal("discovery changed canonical registration operation identity or rate/key policy")
	}
	var selectedWire, staticWire, doc map[string]any
	if json.Unmarshal(ops[0].Wire.Definition, &selectedWire) != nil || json.Unmarshal(staticOps[0].Wire.Definition, &staticWire) != nil || json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid selected OpenAPI wire")
	}
	bodySchema := func(wire map[string]any) map[string]any {
		return wire["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	}
	variants, ok := bodySchema(selectedWire)["oneOf"].([]any)
	if !ok {
		variants, ok = bodySchema(selectedWire)["anyOf"].([]any)
	}
	if !ok || len(variants) != 2 {
		t.Fatal("selected schema does not describe exactly static and discovered alternatives")
	}
	var static, discovered map[string]any
	for _, variant := range variants {
		schema := variant.(map[string]any)
		properties := schema["properties"].(map[string]any)
		if properties["mode"] != nil {
			discovered = schema
		} else {
			static = schema
		}
	}
	if !reflect.DeepEqual(static, bodySchema(staticWire)) || discovered == nil || discovered["additionalProperties"] != false {
		t.Fatal("discovery schema changed legacy static wire or opened discovered input")
	}
	properties := discovered["properties"].(map[string]any)
	required := slices.Clone(discovered["required"].([]any))
	slices.SortFunc(required, func(a, b any) int { return strings.Compare(a.(string), b.(string)) })
	mode := properties["mode"].(map[string]any)
	modeExact := mode["const"] == "discovery" || reflect.DeepEqual(mode["enum"], []any{"discovery"})
	if len(properties) != 3 || !slices.Equal(required, []any{"domains", "mapping", "mode"}) || !modeExact {
		t.Fatal("discovery schema advertises unsupported selectors or mode")
	}
	staticProperties := static["properties"].(map[string]any)
	if !reflect.DeepEqual(properties["domains"], staticProperties["domains"]) || !reflect.DeepEqual(properties["mapping"], staticProperties["mapping"]) {
		t.Fatal("discovery wire changed native domain/mapping bounds")
	}
	resultSchema := func(wire map[string]any) any {
		return wire["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	}
	if !reflect.DeepEqual(resultSchema(selectedWire), resultSchema(staticWire)) || !reflect.DeepEqual(selectedWire["parameters"], staticWire["parameters"]) || !reflect.DeepEqual(selectedWire["security"], staticWire["security"]) || len(doc["paths"].(map[string]any)) != 1 {
		t.Fatal("selected discovery changed safe result, original key, browser security or route surface")
	}
}

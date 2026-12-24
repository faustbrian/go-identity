package ssohttp

import (
	"context"
	"encoding/base64"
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

const providerRegisterSAMLBody = `{"configuration":{"entityID":"urn:example:Case.Exact","redirectEndpoint":"https://idp.example/sso?tenant=original","signingCertificates":["AQID"]},"domains":["one.example","two.example"],"mapping":{"version":2,"subjectClaim":"sub","emailClaim":"email"}}`

// The native composition witness owns DER validation, authorization and durable
// recovery. These doubles delimit transport custody and native-result disclosure.
type providerRegisterSAMLTestOwner struct {
	calls   int
	browser ProviderRegisterOIDCBrowser
	request ProviderRegisterSAMLRequest
	result  sso.ProviderRegisterSamlResult
	err     error
	after   func(context.Context)
}

func (o *providerRegisterSAMLTestOwner) RegisterSAMLProvider(ctx context.Context, b ProviderRegisterOIDCBrowser, r ProviderRegisterSAMLRequest) (sso.ProviderRegisterSamlResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after(ctx)
	}
	return o.result, o.err
}

type providerRegisterSAMLTestRate struct {
	operation string
	user      identity.UserID
	err       error
	retry     time.Duration
}

func (*providerRegisterSAMLTestRate) Configured() bool { return true }
func (a *providerRegisterSAMLTestRate) AdmitProviderRegisterSAML(_ context.Context, _ identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	a.operation, a.user = operation, user
	return a.retry, a.err
}

func providerRegisterSAMLFixture(t *testing.T) (ProviderRegisterSAMLConfig, *providerRegisterSAMLTestOwner, *providerRegisterSAMLTestRate, func(string) *http.Request) {
	t.Helper()
	c, original, _, request := providerRegisterOIDCFixture(t)
	receipt := original.result.Completion
	receipt.Binding.OperationID, receipt.Binding.SchemaID = providerRegisterSAMLOperation, "sso-provider-register-saml-v1"
	receipt.Feature.Operation.OperationID, receipt.Feature.Operation.SchemaID = providerRegisterSAMLOperation, receipt.Binding.SchemaID
	owner := &providerRegisterSAMLTestOwner{result: sso.ProviderRegisterSamlResult{
		Provider:                     sso.Provider{ID: "configured-provider", OrganizationID: c.TrustedOrganizationID, Protocol: "saml", Version: 1, MappingVersion: 2},
		VerificationRequirementCount: 2, Completion: receipt,
	}}
	rate := &providerRegisterSAMLTestRate{}
	config := ProviderRegisterSAMLConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, TrustedOrganizationID: c.TrustedOrganizationID, TrustedOrigin: "https://sp.example", Now: c.Now, MaximumDuration: c.MaximumDuration}
	return config, owner, rate, func(body string) *http.Request {
		r := request(body)
		r.URL.Path, r.RequestURI = providerRegisterSAMLPath, providerRegisterSAMLPath
		r.Header.Set("Idempotency-Key", "original-register-saml")
		return r
	}
}

func providerRegisterSAMLRouter(t *testing.T, c ProviderRegisterSAMLConfig, selected bool) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	services := identityhttp.FeatureServices{}
	if selected {
		feature, err := NewProviderRegisterSAMLFeature(c)
		if err != nil {
			t.Fatal(err)
		}
		services.Features = []identityhttp.Feature{feature}
	}
	ops, err := identityhttp.NewOperationDescriptors(services)
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h, doc
}

func TestProviderRegisterSAMLHTTPOriginalCustodyAndSafeSPProjection(t *testing.T) {
	c, owner, rate, request := providerRegisterSAMLFixture(t)
	h, _ := providerRegisterSAMLRouter(t, c, true)
	var first string
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(providerRegisterSAMLBody))
		if w.Code != 200 {
			t.Fatalf("status=%d: %s", w.Code, w.Body.String())
		}
		if first != "" && first != w.Body.String() {
			t.Fatal("retry changed original projection")
		}
		first = w.Body.String()
		var body map[string]any
		if json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body) != 7 || body["enabled"] != false || body["providerID"] != "configured-provider" || body["version"] != float64(1) || body["mappingVersion"] != float64(2) || body["verificationRequirementCount"] != float64(2) {
			t.Fatalf("unsafe projection: %s", w.Body.String())
		}
		metadata, ok := body["spMetadata"].(map[string]any)
		if !ok || len(metadata) != 2 || metadata["entityID"] != "https://sp.example/saml2/configured-provider/metadata" || metadata["assertionConsumerURL"] != "https://sp.example/saml2/configured-provider/acs" {
			t.Fatalf("wrong deployment SP identity: %s", w.Body.String())
		}
		if w.Header().Get("Set-Cookie") != "" || strings.Contains(first, "AQID") || strings.Contains(first, "idp.example") {
			t.Fatal("disclosed registration input or cookie")
		}
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-register-saml"))
	wantKey, _ := key.Digest([32]byte{1})
	gotKey, _ := owner.request.Key.Digest([32]byte{1})
	spec, err := owner.request.Configuration.Spec()
	if err != nil || spec.EntityID != "urn:example:Case.Exact" || spec.RedirectEndpoint != "https://idp.example/sso?tenant=original" || len(spec.SigningCertificates) != 1 || string(spec.SigningCertificates[0]) != "\x01\x02\x03" || gotKey != wantKey || owner.browser.TenantID != testTenant || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || rate.operation != providerRegisterSAMLOperation || rate.user != "directory-owner" {
		t.Fatal("lost original typed registration custody")
	}
	if _, err := json.Marshal(owner.request); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("serialized keyed registration", err)
	}
}

func TestProviderRegisterSAMLHTTPClosedInputAndBrowserGuards(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		mutate     func(*http.Request)
		status     int
	}{
		{"missing key", "", func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"duplicate key", "", func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") }, 400},
		{"missing cookie", "", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"missing origin", "", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"missing csrf", "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"bearer", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }, 400},
		{"query", "", func(r *http.Request) { r.URL.RawQuery = "organizationID=other" }, 400},
		{"null", `null`, nil, 400},
		{"duplicate configuration", strings.Replace(providerRegisterSAMLBody, `{`, `{"configuration":{},`, 1), nil, 400},
		{"organization", strings.Replace(providerRegisterSAMLBody, `{`, `{"organizationID":"other",`, 1), nil, 400},
		{"command", strings.Replace(providerRegisterSAMLBody, `{`, `{"commandID":"other",`, 1), nil, 400},
		{"provider", strings.Replace(providerRegisterSAMLBody, `{`, `{"providerID":"other",`, 1), nil, 400},
		{"origin override", strings.Replace(providerRegisterSAMLBody, `{`, `{"trustedOrigin":"https://other.example",`, 1), nil, 400},
		{"metadata fetch", strings.Replace(providerRegisterSAMLBody, `{`, `{"metadataURL":"https://idp.example/metadata",`, 1), nil, 400},
		{"both sources", strings.Replace(providerRegisterSAMLBody, `{`, `{"idpMetadata":"<md:EntityDescriptor/>",`, 1), nil, 400},
		{"empty metadata", strings.Replace(providerRegisterSAMLBody, `"configuration":{"entityID":"urn:example:Case.Exact","redirectEndpoint":"https://idp.example/sso?tenant=original","signingCertificates":["AQID"]}`, `"idpMetadata":""`, 1), nil, 400},
		{"metadata not a string", strings.Replace(providerRegisterSAMLBody, `"configuration":{"entityID":"urn:example:Case.Exact","redirectEndpoint":"https://idp.example/sso?tenant=original","signingCertificates":["AQID"]}`, `"idpMetadata":{"xml":"x"}`, 1), nil, 400},
		{"enable", strings.Replace(providerRegisterSAMLBody, `{`, `{"enabled":true,`, 1), nil, 400},
		{"signer", strings.Replace(providerRegisterSAMLBody, `"entityID":`, `"privateKey":"unsupported","entityID":`, 1), nil, 400},
		{"alias", strings.Replace(providerRegisterSAMLBody, `"entityID"`, `"EntityID"`, 1), nil, 400},
		{"duplicate nested", strings.Replace(providerRegisterSAMLBody, `"entityID":`, `"entityID":"urn:other:idp","entityID":`, 1), nil, 400},
		{"empty certificate", strings.Replace(providerRegisterSAMLBody, `"AQID"`, `""`, 1), nil, 400},
		{"noncanonical base64", strings.Replace(providerRegisterSAMLBody, `"AQID"`, `"AQID\n"`, 1), nil, 400},
		{"invalid base64", strings.Replace(providerRegisterSAMLBody, `"AQID"`, `"?"`, 1), nil, 400},
		{"null certificates", strings.Replace(providerRegisterSAMLBody, `["AQID"]`, `null`, 1), nil, 400},
		{"duplicate certificates", strings.Replace(providerRegisterSAMLBody, `["AQID"]`, `["AQID","AQID"]`, 1), nil, 400},
		{"too many certificates", strings.Replace(providerRegisterSAMLBody, `["AQID"]`, `["AQID","AQIE","AQIF","AQIG","AQIH","AQII"]`, 1), nil, 400},
		{"reserved binding query", strings.Replace(providerRegisterSAMLBody, `tenant=original`, `SAMLRequest=other`, 1), nil, 400},
		{"invalid endpoint", strings.Replace(providerRegisterSAMLBody, `https://idp.example`, `http://idp.example`, 1), nil, 400},
		{"invalid domain", strings.Replace(providerRegisterSAMLBody, `one.example`, `One.Example`, 1), nil, 400},
		{"role mapping", strings.Replace(providerRegisterSAMLBody, `"subjectClaim":"sub"`, `"subjectClaim":"sub","roleClaim":"roles"`, 1), nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := providerRegisterSAMLFixture(t)
			h, _ := providerRegisterSAMLRouter(t, c, true)
			body := tc.body
			if body == "" {
				body = providerRegisterSAMLBody
			}
			r := request(body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.calls != 0 || rate.operation != "" {
				t.Fatalf("status=%d native=%d quota=%s: %s", w.Code, owner.calls, rate.operation, w.Body.String())
			}
		})
	}
}

func TestProviderRegisterSAMLHTTPFailureSuppression(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*providerRegisterSAMLTestOwner, *providerRegisterSAMLTestRate)
		status int
	}{
		{"quota", func(_ *providerRegisterSAMLTestOwner, r *providerRegisterSAMLTestRate) {
			r.err = identityhttp.ErrRateLimited
			r.retry = 2 * time.Second
		}, 429},
		{"quota unavailable", func(_ *providerRegisterSAMLTestOwner, r *providerRegisterSAMLTestRate) { r.err = errors.New("private") }, 503},
		{"forbidden", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) { o.err = sso.ErrForbidden }, 403},
		{"unknown", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Completion.Outcome = identity.CommitOutcomeUnknown
		}, 503},
		{"organization", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Provider.OrganizationID = "other"
		}, 503},
		{"protocol", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Provider.Protocol = "oidc"
		}, 503},
		{"enabled", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Provider.Enabled = true
		}, 503},
		{"version", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) { o.result.Provider.Version = 2 }, 503},
		{"mapping", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Provider.MappingVersion = 3
		}, 503},
		{"verified domain", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Provider.VerifiedDomains = []string{"one.example"}
		}, 503},
		{"count", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.VerificationRequirementCount = 1
		}, 503},
		{"tenant", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Completion.Binding.TenantID = "other"
		}, 503},
		{"actor", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Completion.Binding.ActorID = "other"
		}, 503},
		{"user", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Completion.Binding.UserID = "other"
		}, 503},
		{"receipt", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Completion.Feature = nil
		}, 503},
		{"provider path", func(o *providerRegisterSAMLTestOwner, _ *providerRegisterSAMLTestRate) {
			o.result.Provider.ID = "../other"
			o.result.Completion.Binding.RecordID = "../other"
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := providerRegisterSAMLFixture(t)
			tc.mutate(owner, rate)
			h, _ := providerRegisterSAMLRouter(t, c, true)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerRegisterSAMLBody))
			if w.Code != tc.status || strings.Contains(w.Body.String(), "configured-provider") || strings.Contains(w.Body.String(), "spMetadata") || strings.Contains(w.Body.String(), "private") || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
			if strings.HasPrefix(tc.name, "quota") && owner.calls != 0 {
				t.Fatal("quota failure reached native")
			}
			if tc.status == 429 && w.Header().Get("Retry-After") != "2" {
				t.Fatal("lost quota retry")
			}
		})
	}
}

func TestProviderRegisterSAMLHTTPCurrentSessionAndCancellation(t *testing.T) {
	for _, phase := range []string{"before native", "after native", "canceled"} {
		t.Run(phase, func(t *testing.T) {
			c, owner, rate, request := providerRegisterSAMLFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if phase == "before native" {
				now = now.Add(30 * time.Second)
			}
			owner.after = func(context.Context) {
				if phase == "after native" {
					now = now.Add(30 * time.Second)
				}
				if phase == "canceled" {
					cancel()
				}
			}
			h, _ := providerRegisterSAMLRouter(t, c, true)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerRegisterSAMLBody).WithContext(ctx))
			want := 503
			if phase == "before native" {
				want = 403
				if owner.calls != 0 || rate.operation != "" {
					t.Fatal("expired primary reached quota or native")
				}
			}
			if w.Code != want || strings.Contains(w.Body.String(), "spMetadata") {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestProviderRegisterSAMLHTTPConstructorAndWire(t *testing.T) {
	c, owner, _, request := providerRegisterSAMLFixture(t)
	for _, origin := range []identityhttp.Origin{"", "http://sp.example", "https://SP.example", "https://sp.example/", "https://user@sp.example", "https://sp.example?other"} {
		copy := c
		copy.TrustedOrigin = origin
		if _, err := NewProviderRegisterSAMLFeature(copy); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatalf("accepted malformed SP origin %q", origin)
		}
	}
	for _, mutate := range []func(*ProviderRegisterSAMLConfig){
		func(c *ProviderRegisterSAMLConfig) { c.Owner = nil },
		func(c *ProviderRegisterSAMLConfig) { c.Owner = (*providerRegisterSAMLTestOwner)(nil) },
		func(c *ProviderRegisterSAMLConfig) { c.AdminRate = nil },
		func(c *ProviderRegisterSAMLConfig) { c.AdminRate = (*providerRegisterSAMLTestRate)(nil) },
		func(c *ProviderRegisterSAMLConfig) { c.Sessions = nil },
		func(c *ProviderRegisterSAMLConfig) { c.TrustedOrganizationID = "" },
		func(c *ProviderRegisterSAMLConfig) { c.Now = nil },
		func(c *ProviderRegisterSAMLConfig) { c.MaximumDuration = 6 * time.Second },
	} {
		copy := c
		mutate(&copy)
		if _, err := NewProviderRegisterSAMLFeature(copy); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("selected incomplete configuration", err)
		}
	}
	feature, err := NewProviderRegisterSAMLFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := feature.Operations()
	if len(ops) != 1 || ops[0].Route.Path != providerRegisterSAMLPath || ops[0].Record.Idempotency != "keyed" || ops[0].Record.RatePolicy != "rate.admin" {
		t.Fatal("wrong canonical operation")
	}
	h, doc := providerRegisterSAMLRouter(t, c, true)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerRegisterSAMLBody))
	var definition, output, document map[string]any
	if w.Code != 200 || json.Unmarshal(ops[0].Wire.Definition, &definition) != nil || json.Unmarshal(w.Body.Bytes(), &output) != nil || json.Unmarshal(doc.JSON(), &document) != nil {
		t.Fatal("invalid selected wire or HTTP result")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if body["additionalProperties"] != false || !slices.Equal(body["required"].([]any), []any{"domains", "mapping"}) || len(body["properties"].(map[string]any)) != 4 ||
		len(body["oneOf"].([]any)) != 2 || body["properties"].(map[string]any)["idpMetadata"].(map[string]any)["maxLength"] != float64(1<<20) {
		t.Fatal("wire does not match closed input with exactly one IdP source")
	}
	configuration := body["properties"].(map[string]any)["configuration"].(map[string]any)
	properties := configuration["properties"].(map[string]any)
	if configuration["additionalProperties"] != false || len(properties) != 3 || properties["entityID"].(map[string]any)["maxLength"] != float64(1024) || properties["redirectEndpoint"].(map[string]any)["maxLength"] != float64(2048) {
		t.Fatal("wire does not match native scalar bounds")
	}
	certificates := properties["signingCertificates"].(map[string]any)
	if certificates["minItems"] != float64(1) || certificates["maxItems"] != float64(5) || certificates["uniqueItems"] != true || certificates["items"].(map[string]any)["maxLength"] != float64(base64.StdEncoding.EncodedLen(65536)) {
		t.Fatal("wire does not match certificate bounds")
	}
	result := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	metadata := result["properties"].(map[string]any)["spMetadata"].(map[string]any)
	if result["additionalProperties"] != false || len(result["properties"].(map[string]any)) != 7 || len(output) != 7 || metadata["additionalProperties"] != false || len(metadata["properties"].(map[string]any)) != 2 {
		t.Fatal("wire does not match closed safe result")
	}
	for _, field := range result["required"].([]any) {
		if output[field.(string)] == nil {
			t.Fatal("missing documented output", field)
		}
	}
	completion := output["completion"].(map[string]any)
	if len(completion) != 2 || completion["outcome"] != "committed" || len(document["paths"].(map[string]any)) != 1 {
		t.Fatal("wire exposed more than the registration result")
	}
	offHandler, off := providerRegisterSAMLRouter(t, c, false)
	w = httptest.NewRecorder()
	offHandler.ServeHTTP(w, request(providerRegisterSAMLBody))
	if w.Code != 404 || owner.calls != 1 {
		t.Fatal("unselected registration reached native owner")
	}
	if strings.Contains(string(off.JSON()), providerRegisterSAMLPath) {
		t.Fatal("selected SAML registration by default")
	}
}

func TestProviderRegisterSAMLDecodeNativeCertificateCeiling(t *testing.T) {
	key, _ := identity.NewIdempotencyKey([]byte("bounded-saml-registration"))
	for _, size := range []int{65536, 65537} {
		encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", size)))
		body := strings.Replace(providerRegisterSAMLBody, "AQID", encoded, 1)
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &fields); err != nil {
			t.Fatal(err)
		}
		request, err := providerRegisterSAMLDecode(fields, key)
		if size == 65537 {
			if !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("accepted certificate beyond native byte bound")
			}
			continue
		}
		spec, specErr := request.Configuration.Spec()
		if err != nil || specErr != nil || len(spec.SigningCertificates) != 1 || len(spec.SigningCertificates[0]) != size {
			t.Fatal("rejected exact native certificate ceiling")
		}
	}
}

func FuzzProviderRegisterSAMLJSON(f *testing.F) {
	decoder, err := identityhttp.NewRequestDecoder(identityhttp.Limits{
		MaximumHeaderBytes: 4096, MaximumURLBytes: 2048, MaximumBodyBytes: 16384,
		MaximumDecodedBytes: 16384, MaximumFields: 32, MaximumDepth: 8,
	})
	if err != nil {
		f.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("bounded-saml-registration"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(providerRegisterSAMLBody)
	f.Add(`{"configuration":{},"domains":[],"mapping":{}}`)
	f.Add(`{"idpMetadata":"<md:EntityDescriptor/>","domains":["one.example"],"mapping":{"version":2,"subjectClaim":"sub"}}`)
	f.Fuzz(func(t *testing.T, data string) {
		r := httptest.NewRequest(http.MethodPost, providerRegisterSAMLPath, strings.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
		if err != nil {
			return
		}
		parsed, err := providerRegisterSAMLDecode(body, key)
		if err != nil {
			if !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatalf("unexpected decoder error: %v", err)
			}
			return
		}
		if parsed.Key != key {
			t.Fatal("accepted request lost the original retry key")
		}
		if parsed.IDPMetadata != nil {
			if len(parsed.IDPMetadata) == 0 || len(parsed.IDPMetadata) > providerRegisterSAMLMetadataBytes || !reflect.DeepEqual(parsed.Configuration, sso.SAMLConfiguration{}) {
				t.Fatal("accepted metadata request was unbounded or also carried explicit configuration")
			}
			return
		}
		spec, err := parsed.Configuration.Spec()
		if err != nil || len(spec.SigningCertificates) < 1 || len(spec.SigningCertificates) > providerRegisterSAMLCertificates {
			t.Fatal("accepted request lost immutable configuration")
		}
	})
}

func TestProviderRegisterSAMLDecodesASubmittedMetadataDocument(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("submitted-metadata"))
	if err != nil {
		t.Fatal(err)
	}
	explicit := `"configuration":{"entityID":"urn:example:Case.Exact","redirectEndpoint":"https://idp.example/sso?tenant=original","signingCertificates":["AQID"]}`
	const document = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:example:idp"/>`
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.Replace(providerRegisterSAMLBody, explicit, `"idpMetadata":`+string(encoded), 1)), &fields); err != nil {
		t.Fatal(err)
	}
	request, err := providerRegisterSAMLDecode(fields, key)
	if err != nil || string(request.IDPMetadata) != document || !reflect.DeepEqual(request.Configuration, sso.SAMLConfiguration{}) || len(request.Domains) != 2 || request.Key != key {
		t.Fatal("submitted metadata document was not decoded as the only IdP source", err)
	}
	oversized, err := json.Marshal(strings.Repeat("a", (1<<20)+1))
	if err != nil {
		t.Fatal(err)
	}
	candidate := map[string]json.RawMessage{"idpMetadata": oversized, "domains": fields["domains"], "mapping": fields["mapping"]}
	if out, err := providerRegisterSAMLDecode(candidate, key); err == nil || out.IDPMetadata != nil {
		t.Fatal("an oversized metadata document was accepted", err)
	}
}

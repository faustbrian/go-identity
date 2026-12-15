package anonymoushttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	identityhttp "github.com/faustbrian/go-identity/http"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

type signinCaptchaOwner struct {
	*signinOwner
	ordinaryCalls, captchaCalls int
	token                       string
	borrowed                    []byte
}

var _ anonymous.CaptchaSigninIssuer = (*signinCaptchaOwner)(nil)

func (s *signinCaptchaOwner) Signin(ctx context.Context, r anonymous.SigninRequest) (anonymous.SigninResult, error) {
	s.ordinaryCalls++
	return s.signinOwner.Signin(ctx, r)
}

func (s *signinCaptchaOwner) SigninWithCaptcha(ctx context.Context, r anonymous.SigninRequest, token []byte) (anonymous.SigninResult, error) {
	s.captchaCalls++
	s.token, s.borrowed = string(token), token
	return s.signinOwner.Signin(ctx, r)
}

func signinCaptchaFixture(t *testing.T) (anonymoushttp.SigninConfig, *signinCaptchaOwner, func() *http.Request) {
	t.Helper()
	c, owner, request := signinFixture(t)
	work := &signinCaptchaOwner{signinOwner: owner}
	c.Service = work
	c.Network.Limits.MaximumBodyBytes = 32 << 10
	c.Network.Limits.MaximumDecodedBytes = 32 << 10
	return c, work, request
}

func signinCaptchaBody(fields string) string {
	return `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","callbackURL":""` + fields + `}`
}

func signinCaptchaDocument(t *testing.T, c anonymoushttp.SigninConfig, selected bool) (http.Handler, []byte) {
	t.Helper()
	config := anonymoushttp.FeatureConfig{Signin: &c}
	var feature identityhttp.Feature
	var err error
	if selected {
		feature, err = anonymoushttp.NewFeatureWithSigninCaptcha(config)
	} else {
		feature, err = anonymoushttp.NewFeature(config)
	}
	if err != nil || feature.ID() != "identity/anonymous" {
		t.Fatal("signin CAPTCHA feature", err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Anonymous CAPTCHA", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(doc.Operations()) != 1 {
		t.Fatal("signin CAPTCHA composition", err)
	}
	return h, doc.JSON()
}

func TestSigninCaptchaPreservesNativeCustodyAndClearsBorrowedBytes(t *testing.T) {
	const token = " synthetic-anonymous-provider-response \t"
	encoded, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"fresh", "denied", "native error", "unknown", "replay", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, request := signinCaptchaFixture(t)
			r := request()
			want := http.StatusOK
			if mode == "denied" {
				want = http.StatusForbidden
			} else {
				result := freshGuestResult(t, c)
				owner.result = &result
			}
			switch mode {
			case "native error":
				owner.err = errors.New(token)
				want = http.StatusServiceUnavailable
			case "unknown":
				owner.result.Outcome = identity.CommitOutcomeUnknown
				owner.err = identity.UnknownCommitError{CommandID: owner.result.Session.CommandID}
				want = http.StatusServiceUnavailable
			case "replay":
				owner.result.Replayed = true
			case "cancelled":
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				r = r.WithContext(ctx)
				owner.onSignin = func(context.Context) { cancel() }
				want = http.StatusServiceUnavailable
			}
			h, document := signinCaptchaDocument(t, c, true)
			if owner.calls != 0 || owner.reads != 0 {
				t.Fatal("construction invoked the native owner")
			}
			r = replaceBody(r, signinCaptchaBody(`,"captchaToken":`+string(encoded))).WithContext(r.Context())
			out := httptest.NewRecorder()
			h.ServeHTTP(out, r)
			if out.Code != want || owner.captchaCalls != 1 || owner.ordinaryCalls != 0 || owner.calls != 1 || owner.reads != 1 {
				t.Fatalf("selected native signin: status %d, want %d", out.Code, want)
			}
			input := owner.request
			key, err := identity.NewIdempotencyKey([]byte("original-guest-attempt"))
			if err != nil {
				t.Fatal(err)
			}
			wantDigest, err := key.Digest([32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			digest, err := input.IdempotencyKey.Digest([32]byte{1})
			if err != nil || digest != wantDigest || input.TenantID != "tenant-a" || input.PreAuthID != "AQEBAQEBAQEBAQEBAQEBAQ" || input.Cookie.Token() != r.Cookies()[0].Value || input.Device == "" || input.Network != "198.51.100.7" || input.Origin != string(c.Origin) || input.CallbackURL != c.CallbackURL || input.Caller.Request.Action != "identity.anonymous.signin" || string(input.Caller.Request.Subject.ID) != string(c.ActorID) {
				t.Fatal("CAPTCHA selection changed original keyed browser custody")
			}
			if owner.token != token || len(owner.borrowed) != len(token) || !bytes.Equal(owner.borrowed, make([]byte, len(token))) {
				t.Fatal("provider response was normalized or retained after the bounded call")
			}
			if strings.Contains(out.Body.String(), "captchaToken") || strings.Contains(out.Body.String(), "synthetic-anonymous-provider-response") || strings.Contains(out.Header().Get("Set-Cookie"), "synthetic-anonymous-provider-response") {
				t.Fatal("provider response was disclosed")
			}
			var response anonymoushttp.SigninResponse
			if json.Unmarshal(out.Body.Bytes(), &response) != nil || out.Header().Get("Cache-Control") != "no-store" || out.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("selected signin lost its bounded browser response")
			}
			if mode == "fresh" {
				cookies := out.Result().Cookies()
				if !response.SignedIn || len(cookies) != 1 || cookies[0].Name != "__Host-identity_guest" || !cookies[0].Secure || !cookies[0].HttpOnly || out.Header().Get("X-CSRF-Token") == "" {
					t.Fatal("fresh guest cookie and synchronizer were not delivered")
				}
			} else if response.SignedIn || len(out.Result().Cookies()) != 0 || out.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("failure or history delivered new guest credentials")
			}
			if mode == "unknown" && response.CommitOutcome != "unknown" || mode == "replay" && (!response.Replayed || response.Recovery == nil) {
				t.Fatal("selected signin lost original recovery metadata")
			}
			validateSigninCaptchaResponse(t, document, out)
		})
	}
}

func validateSigninCaptchaResponse(t *testing.T, document []byte, out *httptest.ResponseRecorder) {
	t.Helper()
	doc, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := doc.Raw()
	status := "200"
	if out.Code == http.StatusForbidden {
		status = "403"
	} else if out.Code == http.StatusServiceUnavailable {
		status = "503"
	}
	for _, name := range []string{"paths", "/v1/anonymous/signin", "post", "responses", status, "content", "application/json", "schema"} {
		var found bool
		node, found = node.Lookup(name)
		if !found {
			t.Fatal("selected response schema missing")
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(out.Body.Bytes()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(t.Context(), doc, node, instance, validate.InstanceOptions{})
	if err != nil || !report.Valid() {
		t.Fatal("actual selected signin response disagrees with OpenAPI", err)
	}
}

func TestSigninCaptchaClosedInputAndByteBounds(t *testing.T) {
	for _, item := range []struct {
		name, field string
		accepted    bool
	}{
		{"missing", "", false},
		{"null", `,"captchaToken":null`, false},
		{"empty", `,"captchaToken":""`, false},
		{"boolean", `,"captchaToken":true`, false},
		{"unknown field", `,"captchaToken":"a","other":false`, false},
		{"duplicate", `,"captchaToken":"a","captchaToken":"b"`, false},
		{"one byte", `,"captchaToken":"a"`, true},
		{"remember", `,"captchaToken":"a","remember":false`, true},
		{"8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4096) + `"`, true},
		{"over 8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			c, owner, request := signinCaptchaFixture(t)
			h, _ := signinCaptchaDocument(t, c, true)
			out := httptest.NewRecorder()
			h.ServeHTTP(out, replaceBody(request(), signinCaptchaBody(item.field)))
			want, calls := http.StatusBadRequest, 0
			if item.accepted {
				want, calls = http.StatusForbidden, 1
			}
			if out.Code != want || owner.captchaCalls != calls || owner.reads != calls || owner.ordinaryCalls != 0 {
				t.Fatalf("CAPTCHA input reached wrong path: status %d, want %d", out.Code, want)
			}
		})
	}
}

func TestSigninCaptchaRetainsOriginalBrowserAdmission(t *testing.T) {
	for _, denied := range []string{"origin", "flow", "device", "key", "duplicate key", "authorization", "callback"} {
		t.Run(denied, func(t *testing.T) {
			c, owner, request := signinCaptchaFixture(t)
			h, _ := signinCaptchaDocument(t, c, true)
			r := replaceBody(request(), signinCaptchaBody(`,"captchaToken":"synthetic-provider-response"`))
			want := http.StatusBadRequest
			switch denied {
			case "origin":
				r.Header.Set("Origin", "https://foreign.example")
				want = http.StatusForbidden
			case "flow", "device":
				cookies := r.Cookies()
				r.Header.Del("Cookie")
				for _, cookie := range cookies {
					if denied == "flow" && cookie.Name != "__Host-identity_flow" || denied == "device" && cookie.Name != "__Host-identity_device" {
						r.AddCookie(cookie)
					}
				}
			case "key":
				r.Header.Del("Idempotency-Key")
			case "duplicate key":
				r.Header.Add("Idempotency-Key", "original-guest-attempt")
			case "authorization":
				r.Header.Set("Authorization", "Bearer synthetic")
			case "callback":
				r = replaceBody(r, strings.Replace(signinCaptchaBody(`,"captchaToken":"synthetic-provider-response"`), `"callbackURL":""`, `"callbackURL":"https://foreign.example"`, 1))
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, r)
			if out.Code != want || owner.captchaCalls != 0 || owner.ordinaryCalls != 0 || owner.reads != 0 {
				t.Fatal("CAPTCHA selection bypassed original browser admission")
			}
		})
	}
}

func TestSigninCaptchaRetainsSharedRateAdmission(t *testing.T) {
	c, owner, request := signinCaptchaFixture(t)
	h, _ := signinCaptchaDocument(t, c, true)
	for i := range 21 {
		out := httptest.NewRecorder()
		h.ServeHTTP(out, replaceBody(request(), signinCaptchaBody(`,"captchaToken":"synthetic-provider-response"`)))
		if i < 10 && out.Code != http.StatusForbidden || i >= 10 && (out.Code != http.StatusTooManyRequests || out.Header().Get("Retry-After") == "") {
			t.Fatalf("selected signin lost native-source rate admission: attempt %d status %d", i+1, out.Code)
		}
	}
	if owner.captchaCalls != 10 || owner.ordinaryCalls != 0 || owner.reads != 20 {
		t.Fatal("rate-limited signin reached protected native work")
	}
}

func TestSigninCaptchaDoesNotSelectSiblingAnonymousProfiles(t *testing.T) {
	c, owner, request := signinCaptchaFixture(t)
	deletion, deleteOwner, _, deleteRequest := deletionFixture(t)
	upgrade, upgradeOwner, _, upgradeRequest := upgradeFixture(t)
	feature, err := anonymoushttp.NewFeatureWithSigninCaptcha(anonymoushttp.FeatureConfig{Signin: &c, Deletion: &deletion, Upgrade: &upgrade})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Selected anonymous", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(doc.Operations()) != 3 {
		t.Fatal("combined anonymous composition", err)
	}
	for _, r := range []*http.Request{deleteRequest(), upgradeRequest()} {
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		if out.Code != http.StatusOK {
			t.Fatalf("signin CAPTCHA changed sibling anonymous profile: status %d", out.Code)
		}
	}
	out := httptest.NewRecorder()
	h.ServeHTTP(out, replaceBody(request(), signinCaptchaBody(`,"captchaToken":"synthetic-provider-response"`)))
	if out.Code != http.StatusForbidden || owner.captchaCalls != 1 || owner.ordinaryCalls != 0 || deleteOwner.calls != 1 || upgradeOwner.calls != 1 {
		t.Fatal("combined feature selected the wrong native workflows")
	}
}

func TestSigninCaptchaRequiresTheConfiguredNativeOwner(t *testing.T) {
	c, _, _ := signinFixture(t)
	typedNil := c
	var absent *signinCaptchaOwner
	typedNil.Service = absent
	for _, config := range []anonymoushttp.FeatureConfig{{}, {Signin: &c}, {Signin: &typedNil}} {
		feature, err := anonymoushttp.NewFeatureWithSigninCaptcha(config)
		if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" {
			t.Fatal("CAPTCHA selection accepted missing signin or an ordinary-only native owner")
		}
	}
}

func TestSigninCaptchaWireAndLegacySelection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		c, owner, request := signinCaptchaFixture(t)
		h, document := signinCaptchaDocument(t, c, selected)
		var doc struct {
			Paths map[string]map[string]struct {
				OperationID string `json:"operationId"`
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							AdditionalProperties *bool
							Required             []string
							Properties           map[string]struct {
								Type      string
								WriteOnly bool
								MinLength int
								MaxLength int
							}
						}
					}
				}
				Responses json.RawMessage
			}
		}
		if json.Unmarshal(document, &doc) != nil || len(doc.Paths) != 1 {
			t.Fatal("selected signin added an unrelated route")
		}
		op := doc.Paths["/v1/anonymous/signin"]["post"]
		schema := op.RequestBody.Content["application/json"].Schema
		field, present := schema.Properties["captchaToken"]
		if op.OperationID != "identity.anonymous.signin" || schema.AdditionalProperties == nil || *schema.AdditionalProperties || present != selected || slices.Contains(schema.Required, "captchaToken") != selected {
			t.Fatal("CAPTCHA selection changed the canonical closed request contract")
		}
		if selected && (field.Type != "string" || !field.WriteOnly || field.MinLength != 1 || field.MaxLength != 8192) || strings.Contains(string(op.Responses), "captchaToken") {
			t.Fatal("selected wire lost bounded write-only provider custody")
		}
		body := signinCaptchaBody("")
		if selected {
			body = signinCaptchaBody(`,"captchaToken":"synthetic-provider-response"`)
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, replaceBody(request(), body))
		if out.Code != http.StatusForbidden || owner.calls != 1 || selected && (owner.captchaCalls != 1 || owner.ordinaryCalls != 0) || !selected && (owner.captchaCalls != 0 || owner.ordinaryCalls != 1) {
			t.Fatal("selection dispatched the wrong native method")
		}
		if !selected {
			out = httptest.NewRecorder()
			h.ServeHTTP(out, replaceBody(request(), signinCaptchaBody(`,"remember":false,"captchaToken":"synthetic-provider-response"`)))
			if out.Code != http.StatusBadRequest || owner.calls != 1 || owner.reads != 1 {
				t.Fatal("ordinary signin accepted an unselected CAPTCHA field")
			}
		}
	}
}

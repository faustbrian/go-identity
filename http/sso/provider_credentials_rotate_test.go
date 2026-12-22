package ssohttp

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

const providerCredentialsRotateBody = `{"providerID":"configured-provider","expectedVersion":3,"credentialReference":{"envelope":"AQID","generation":"18446744073709551615","issuedAt":"2026-12-14T08:00:00.123456Z","expiresAt":"2026-12-14T08:01:00.123456Z"},"overlapPolicy":{"mode":"none"}}`

type providerCredentialsRotateTestIngress struct {
	calls   int
	wire    []byte
	binding sso.CredentialReferenceContext
	err     error
	service *envelope.Service
	after   func(context.Context)
}

func (i *providerCredentialsRotateTestIngress) ParseProviderCredentialReference(ctx context.Context, wire []byte, binding sso.CredentialReferenceContext) (sso.EncryptedCredentialReference, error) {
	i.calls++
	i.wire = append([]byte(nil), wire...)
	i.binding = binding
	if i.after != nil {
		i.after(ctx)
	}
	if i.service != nil {
		return sso.NewEncryptedCredentialReference(ctx, i.service, wire, binding)
	}
	return sso.EncryptedCredentialReference{}, i.err
}

type providerCredentialsRotateTestKeys struct{ aead cipher.AEAD }

func (k providerCredentialsRotateTestKeys) GenerateDataKey(_ context.Context, key string, aad envelope.Context) (envelope.DataKey, error) {
	raw := make([]byte, envelope.DataKeySize)
	if _, err := rand.Read(raw); err != nil {
		return envelope.DataKey{}, err
	}
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		clear(raw)
		return envelope.DataKey{}, err
	}
	return envelope.NewDataKey(raw, k.aead.Seal(nonce, nonce, raw, append([]byte(key), aad.AdditionalData()...)), key)
}
func (k providerCredentialsRotateTestKeys) DecryptDataKey(_ context.Context, key string, wire []byte, aad envelope.Context) ([]byte, error) {
	if len(wire) < k.aead.NonceSize()+k.aead.Overhead() {
		return nil, envelope.ErrInvalidRequest
	}
	return k.aead.Open(nil, wire[:k.aead.NonceSize()], wire[k.aead.NonceSize():], append([]byte(key), aad.AdditionalData()...))
}

type providerCredentialsRotateTestOwner struct {
	calls   int
	browser ProviderCredentialsRotateBrowser
	request ProviderCredentialsRotateRequest
	result  sso.ProviderCredentialsRotateResult
	err     error
	after   func(context.Context)
}

func (o *providerCredentialsRotateTestOwner) RotateProviderCredentials(ctx context.Context, b ProviderCredentialsRotateBrowser, r ProviderCredentialsRotateRequest) (sso.ProviderCredentialsRotateResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after(ctx)
	}
	return o.result, o.err
}

type providerCredentialsRotateTestRate struct {
	calls     int
	err       error
	operation string
	user      identity.UserID
}

func (*providerCredentialsRotateTestRate) Configured() bool { return true }
func (r *providerCredentialsRotateTestRate) AdmitProviderCredentialsRotate(_ context.Context, _ identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	r.calls++
	r.operation, r.user = operation, user
	return time.Second, r.err
}

func providerCredentialsRotateFixture(t *testing.T, referenceOffset ...time.Duration) (ProviderCredentialsRotateConfig, *providerCredentialsRotateTestOwner, *providerCredentialsRotateTestIngress, *providerCredentialsRotateTestRate, func(string) *http.Request, string) {
	t.Helper()
	c, original, _, request := providerUpdateFixture(t)
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(raw)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	service, err := envelope.NewService(providerCredentialsRotateTestKeys{aead})
	if err != nil {
		t.Fatal(err)
	}
	binding := sso.CredentialReferenceContext{TenantID: string(testTenant), OrganizationID: "configured-organization", ProviderID: "configured-provider", Protocol: "oidc", Purpose: "client-secret", Generation: 1, ProviderVersion: 3, Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: "configured-key", IssuedAt: c.Now().UTC().Truncate(time.Microsecond), ExpiresAt: c.Now().UTC().Truncate(time.Microsecond).Add(time.Minute)}
	if len(referenceOffset) > 0 {
		binding.IssuedAt = binding.IssuedAt.Add(referenceOffset[0])
		binding.ExpiresAt = binding.ExpiresAt.Add(referenceOffset[0])
	}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 32)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	sealed, err := service.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: plain, KeyReference: binding.EnvelopeKeyID, Context: aad})
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(providerCredentialsRotateBody, `"AQID"`, `"`+base64.RawURLEncoding.EncodeToString(wire)+`"`, 1)
	body = strings.Replace(body, `"18446744073709551615"`, `"1"`, 1)
	body = strings.Replace(body, "2026-12-14T08:00:00.123456Z", binding.IssuedAt.Format(time.RFC3339Nano), 1)
	body = strings.Replace(body, "2026-12-14T08:01:00.123456Z", binding.ExpiresAt.Format(time.RFC3339Nano), 1)
	owner := &providerCredentialsRotateTestOwner{result: sso.ProviderCredentialsRotateResult{ProviderID: "configured-provider", Version: 4, Active: true, Completion: original.result.Completion}}
	owner.result.Completion.Binding.OperationID = providerCredentialsRotateOperation
	owner.result.Completion.Binding.SchemaID = "sso-disabled-static-oidc-credentials-rotate-v1"
	owner.result.Completion.Feature.Operation.OperationID = providerCredentialsRotateOperation
	owner.result.Completion.Feature.Operation.SchemaID = owner.result.Completion.Binding.SchemaID
	ingress, rate := &providerCredentialsRotateTestIngress{service: service}, &providerCredentialsRotateTestRate{}
	config := ProviderCredentialsRotateConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, Ingress: ingress, TrustedOrganizationID: binding.OrganizationID, EnvelopeKeyID: binding.EnvelopeKeyID, Now: c.Now, MaximumDuration: c.MaximumDuration}
	return config, owner, ingress, rate, func(body string) *http.Request {
		r := request(body)
		r.URL.Path = providerCredentialsRotatePath
		r.RequestURI = providerCredentialsRotatePath
		r.Header.Set("Idempotency-Key", "original-credential-rotation")
		return r
	}, body
}

func TestProviderCredentialsRotateHTTPPreservesQualifiedCustody(t *testing.T) {
	c, owner, ingress, rate, request, body := providerCredentialsRotateFixture(t)
	h, err := newProviderCredentialsRotateHTTP(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	if w.Code != 200 || owner.calls != 1 || ingress.calls != 1 || rate.calls != 1 {
		t.Fatalf("status=%d owner=%d ingress=%d rate=%d", w.Code, owner.calls, ingress.calls, rate.calls)
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-credential-rotation"))
	want, _ := key.Digest([32]byte{1})
	got, _ := owner.request.Key.Digest([32]byte{1})
	if got != want || owner.request.CredentialReference.Context() != ingress.binding || owner.request.OverlapPolicy.Validate() != nil || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != providerCredentialsRotateOperation || rate.user != "directory-owner" {
		t.Fatal("lost original qualified custody")
	}
	var output map[string]json.RawMessage
	if json.Unmarshal(w.Body.Bytes(), &output) != nil || len(output) != 5 || string(output["active"]) != "true" || string(output["reconciliationRequired"]) != "false" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("unsafe output")
	}
}

func TestProviderCredentialsRotateHTTPContainsNativeFailuresAndUnresolvedResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*providerCredentialsRotateTestOwner)
		status int
	}{
		{"denied", func(o *providerCredentialsRotateTestOwner) { o.err = sso.ErrForbidden }, 403},
		{"conflict", func(o *providerCredentialsRotateTestOwner) { o.err = sso.ErrConflict }, 409},
		{"unavailable", func(o *providerCredentialsRotateTestOwner) { o.err = errors.New("private ingress detail") }, 503},
		{"unknown", func(o *providerCredentialsRotateTestOwner) {
			o.result.Completion.Outcome = identity.CommitOutcomeUnknown
		}, 503},
		{"reconciliation", func(o *providerCredentialsRotateTestOwner) {
			o.result.Active = false
			o.result.ReconciliationRequired = true
		}, 503},
		{"inactive", func(o *providerCredentialsRotateTestOwner) { o.result.Active = false }, 503},
		{"foreign provider", func(o *providerCredentialsRotateTestOwner) { o.result.ProviderID = "other" }, 503},
		{"wrong successor", func(o *providerCredentialsRotateTestOwner) { o.result.Version = 5 }, 503},
		{"foreign tenant", func(o *providerCredentialsRotateTestOwner) { o.result.Completion.Binding.TenantID = "other" }, 503},
		{"foreign user", func(o *providerCredentialsRotateTestOwner) { o.result.Completion.Binding.UserID = "other" }, 503},
		{"foreign record", func(o *providerCredentialsRotateTestOwner) { o.result.Completion.Binding.RecordID = "other" }, 503},
		{"wrong operation", func(o *providerCredentialsRotateTestOwner) {
			o.result.Completion.Binding.OperationID = providerEnableOperation
		}, 503},
		{"missing feature", func(o *providerCredentialsRotateTestOwner) { o.result.Completion.Feature = nil }, 503},
		{"wrong before", func(o *providerCredentialsRotateTestOwner) { o.result.Completion.Feature.BeforeVersion = 2 }, 503},
		{"wrong after", func(o *providerCredentialsRotateTestOwner) { o.result.Completion.Feature.AfterVersion = 5 }, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o, _, _, request, body := providerCredentialsRotateFixture(t)
			tc.mutate(o)
			h, err := newProviderCredentialsRotateHTTP(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(body))
			if w.Code != tc.status || strings.Contains(w.Body.String(), "configured-provider") || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestProviderCredentialsRotateHTTPStopsWhenIngressCancelsOrAuthorityExpires(t *testing.T) {
	for _, cancelDuring := range []bool{false, true} {
		c, o, i, _, request, body := providerCredentialsRotateFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if cancelDuring {
			i.after = func(context.Context) { cancel() }
		} else {
			cancel()
		}
		h, err := newProviderCredentialsRotateHTTP(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body).WithContext(ctx))
		if w.Code != 503 || o.calls != 0 {
			t.Fatal("cancellation reached native mutation")
		}
	}
	for _, expireAtOwner := range []bool{false, true} {
		c, o, i, _, request, body := providerCredentialsRotateFixture(t)
		at := c.Now()
		c.Now = func() time.Time { return at }
		expire := func(context.Context) { at = at.Add(48 * time.Hour) }
		if expireAtOwner {
			o.after = expire
		} else {
			i.after = expire
		}
		h, err := newProviderCredentialsRotateHTTP(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body))
		if w.Code != 503 || !expireAtOwner && o.calls != 0 || strings.Contains(w.Body.String(), "configured-provider") {
			t.Fatal("expired primary authority reached mutation or disclosure")
		}
	}
}

func TestProviderCredentialsRotateConfigAndCustodyDenyInvalidConstructionAndSerialization(t *testing.T) {
	for _, mutate := range []func(*ProviderCredentialsRotateConfig){
		func(c *ProviderCredentialsRotateConfig) { c.Owner = nil }, func(c *ProviderCredentialsRotateConfig) { c.Ingress = (*providerCredentialsRotateTestIngress)(nil) }, func(c *ProviderCredentialsRotateConfig) { c.AdminRate = nil }, func(c *ProviderCredentialsRotateConfig) { c.Sessions = nil }, func(c *ProviderCredentialsRotateConfig) { c.Now = nil }, func(c *ProviderCredentialsRotateConfig) { c.TrustedOrganizationID = "" }, func(c *ProviderCredentialsRotateConfig) { c.EnvelopeKeyID = "" }, func(c *ProviderCredentialsRotateConfig) { c.MaximumDuration = 0 },
	} {
		c, o, i, rate, _, _ := providerCredentialsRotateFixture(t)
		mutate(&c)
		if _, err := NewProviderCredentialsRotateFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) || o.calls != 0 || i.calls != 0 || rate.calls != 0 {
			t.Fatal("invalid construction accepted or performed work")
		}
	}
	if _, err := json.Marshal(ProviderCredentialsRotateBrowser{}); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("serialized browser custody")
	}
	if _, err := json.Marshal(ProviderCredentialsRotateRequest{}); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("serialized credential intent")
	}
	if fmt.Sprintf("%+v", ProviderCredentialsRotateRequest{}) != "ssohttp.ProviderCredentialsRotateRequest(redacted)" || fmt.Sprintf("%#v", ProviderCredentialsRotateBrowser{}) != "ssohttp.ProviderCredentialsRotateBrowser(redacted)" {
		t.Fatal("formatted credential custody")
	}
}

func TestProviderCredentialsRotateHTTPFailsBeforeEncryptedIngress(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
	}{
		{"missing key", func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"duplicate key", func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") }, 403},
		{"missing csrf", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"missing cookie", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer unsupported") }, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o, i, rate, request, body := providerCredentialsRotateFixture(t)
			h, err := newProviderCredentialsRotateHTTP(c)
			if err != nil {
				t.Fatal(err)
			}
			r := request(body)
			tc.mutate(r)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || o.calls != 0 || i.calls != 0 || rate.calls != 0 {
				t.Fatalf("status=%d", w.Code)
			}
		})
	}
	for _, err := range []error{identityhttp.ErrRateLimited, sso.ErrUnavailable} {
		c, o, i, rate, request, body := providerCredentialsRotateFixture(t)
		rate.err = err
		h, e := newProviderCredentialsRotateHTTP(c)
		if e != nil {
			t.Fatal(e)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body))
		if w.Code < 400 || o.calls != 0 || i.calls != 0 {
			t.Fatal("rate denial reached ingress")
		}
	}
}

func providerCredentialsRotateDecodeTest(t *testing.T, body string, ingress ProviderCredentialsRotateIngress) (ProviderCredentialsRotateRequest, error) {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("original-credential-rotation"))
	if err != nil {
		t.Fatal(err)
	}
	return providerCredentialsRotateDecode(t.Context(), fields, key, testTenant, "configured-organization", "configured-key", ingress)
}

func TestProviderCredentialsRotateHTTPPreservesExpiredOriginalReferenceForNativeRecovery(t *testing.T) {
	c, o, i, _, request, body := providerCredentialsRotateFixture(t, -2*time.Minute)
	h, err := newProviderCredentialsRotateHTTP(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	if w.Code != 200 || o.calls != 1 || !errors.Is(o.request.CredentialReference.ValidateAt(c.Now()), sso.ErrForbidden) || o.request.CredentialReference.Context() != i.binding {
		t.Fatal("transport prevented native original-command recovery")
	}
}

func TestProviderCredentialsRotateDecodePreservesOriginalBoundedIngress(t *testing.T) {
	ingress := &providerCredentialsRotateTestIngress{err: sso.ErrForbidden}
	_, err := providerCredentialsRotateDecodeTest(t, providerCredentialsRotateBody, ingress)
	if !errors.Is(err, sso.ErrForbidden) || ingress.calls != 1 || string(ingress.wire) != "\x01\x02\x03" {
		t.Fatal("original encrypted bytes did not reach qualified ingress")
	}
	binding := ingress.binding
	if binding.TenantID != string(testTenant) || binding.OrganizationID != "configured-organization" || binding.ProviderID != "configured-provider" || binding.ProviderVersion != 3 || binding.Generation != ^uint64(0) || binding.Protocol != "oidc" || binding.Purpose != "client-secret" || binding.Audience != "identity.sso.provider.credentials-rotate" || binding.EnvelopeKeyID != "configured-key" || binding.IssuedAt.Format(time.RFC3339Nano) != "2026-12-14T08:00:00.123456Z" || binding.ExpiresAt.Format(time.RFC3339Nano) != "2026-12-14T08:01:00.123456Z" {
		t.Fatal("lost original reference or trusted binding")
	}
}

func TestProviderCredentialsRotateDecodeRejectsUnsupportedInputBeforeIngress(t *testing.T) {
	for _, tc := range []struct{ name, old, replacement string }{
		{"provider alias", `"providerID"`, `"providerId"`},
		{"extra selector", `"expectedVersion":3`, `"expectedVersion":3,"organizationID":"other"`},
		{"caller command", `"expectedVersion":3`, `"expectedVersion":3,"commandID":"other"`},
		{"body key", `"expectedVersion":3`, `"expectedVersion":3,"idempotencyKey":"other"`},
		{"zero version", `"expectedVersion":3`, `"expectedVersion":0`},
		{"maximum version", `"expectedVersion":3`, `"expectedVersion":18446744073709551615`},
		{"string version", `"expectedVersion":3`, `"expectedVersion":"3"`},
		{"empty provider", `"configured-provider"`, `""`},
		{"credential selector", `"envelope":"AQID"`, `"envelope":"AQID","protocol":"oauth2"`},
		{"plaintext", `"envelope":"AQID"`, `"clientSecret":"not-accepted"`},
		{"padded encoding", `"AQID"`, `"AQI="`},
		{"noncanonical encoding", `"AQID"`, `"AR"`},
		{"empty envelope", `"AQID"`, `""`},
		{"oversized envelope", `"AQID"`, `"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32769)) + `"`},
		{"zero generation", `"18446744073709551615"`, `"0"`},
		{"leading zero generation", `"18446744073709551615"`, `"01"`},
		{"numeric generation", `"generation":"18446744073709551615"`, `"generation":1`},
		{"overflow generation", `"18446744073709551615"`, `"18446744073709551616"`},
		{"submicrosecond time", `00.123456Z`, `00.123456001Z`},
		{"noncanonical time", `00.123456Z`, `00.123456+00:00`},
		{"noncanonical fractional time", `00.123456Z`, `00.1234560Z`},
		{"inverted lifetime", `01:00.123456Z`, `00:00.123456Z`},
		{"implicit overlap", `{"mode":"none"}`, `{}`},
		{"extra overlap", `{"mode":"none"}`, `{"mode":"none","seconds":0}`},
		{"unsupported overlap", `{"mode":"none"}`, `{"mode":"grace"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ingress := &providerCredentialsRotateTestIngress{}
			out, err := providerCredentialsRotateDecodeTest(t, strings.Replace(providerCredentialsRotateBody, tc.old, tc.replacement, 1), ingress)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || ingress.calls != 0 || out.ProviderID != "" {
				t.Fatal("unsupported input reached ingress or returned partial request")
			}
		})
	}
}

func TestProviderCredentialsRotateDecodeRejectsUnqualifiedIngressResult(t *testing.T) {
	ingress := &providerCredentialsRotateTestIngress{}
	out, err := providerCredentialsRotateDecodeTest(t, providerCredentialsRotateBody, ingress)
	if !errors.Is(err, sso.ErrUnavailable) || ingress.calls != 1 || out.ProviderID != "" {
		t.Fatal("zero ingress reference became a qualified request")
	}
}

func TestProviderCredentialsRotateEnabledCutoverIsSelectedPerRoute(t *testing.T) {
	serve := func(t *testing.T, selected bool, mode string) (*httptest.ResponseRecorder, *providerCredentialsRotateTestOwner, *providerCredentialsRotateTestIngress) {
		t.Helper()
		c, owner, ingress, _, request, body := providerCredentialsRotateFixture(t)
		c.EnabledCutover = selected
		h, err := newProviderCredentialsRotateHTTP(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(strings.Replace(body, `{"mode":"none"}`, `{"mode":"`+mode+`"}`, 1)))
		return w, owner, ingress
	}
	if w, owner, ingress := serve(t, false, "enabled-immediate"); w.Code != 400 || owner.calls != 0 || ingress.calls != 0 {
		t.Fatal("unselected route accepted enabled cutover", w.Code)
	}
	w, owner, _ := serve(t, true, "enabled-immediate")
	if w.Code != 200 || owner.calls != 1 || owner.request.OverlapPolicy.ValidateForEnabledProvider() != nil || owner.request.OverlapPolicy.Validate() == nil {
		t.Fatal("selected route did not hand the enabled policy to the owner", w.Code)
	}
	if w, owner, _ := serve(t, true, "none"); w.Code != 200 || owner.calls != 1 || owner.request.OverlapPolicy.Validate() != nil {
		t.Fatal("selected route lost the disabled no-overlap profile", w.Code)
	}
	if w, owner, _ := serve(t, true, "grace"); w.Code != 400 || owner.calls != 0 {
		t.Fatal("selected route accepted an unsupported overlap mode", w.Code)
	}
	c, _, _, _, _, _ := providerCredentialsRotateFixture(t)
	c.EnabledCutover = true
	for _, protocol := range []string{"oidc", "oauth2", "saml"} {
		if _, err := newProviderCredentialsRotateHTTPForProtocol(c, protocol); err != nil {
			t.Fatal("enabled cutover could not be selected for a protocol route", protocol, err)
		}
		for _, selected := range []bool{false, true} {
			wire := string(providerCredentialsRotateWire("__Host-session", protocol, selected).Definition)
			if strings.Contains(wire, "enabled-immediate") != selected {
				t.Fatal("published schema does not match the enabled cutover selection", protocol, selected)
			}
		}
	}
	// The selection maps the mode for every protocol route's own credential.
	var fields map[string]json.RawMessage
	body := strings.Replace(providerCredentialsRotateBody, `{"mode":"none"}`, `{"mode":"enabled-immediate"}`, 1)
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("original-credential-rotation"))
	if err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"oauth2", "saml"} {
		for _, selected := range []bool{false, true} {
			ingress := &providerCredentialsRotateTestIngress{err: sso.ErrForbidden}
			_, err := providerCredentialsRotateDecodeSelected(t.Context(), fields, key, testTenant, "configured-organization", "configured-key", protocol, selected, ingress)
			if selected && (!errors.Is(err, sso.ErrForbidden) || ingress.calls != 1) || !selected && (!errors.Is(err, identityhttp.ErrInvalidInput) || ingress.calls != 0) {
				t.Fatal("enabled mode selection did not apply per route", protocol, selected, err)
			}
		}
	}
}

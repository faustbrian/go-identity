package oauthserverbase

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

type sessionTokenRouterRates struct{ ratelimit.StrictBackend }

func (sessionTokenRouterRates) Name() string { return "session-token-router-metadata" }
func (sessionTokenRouterRates) AdmitStrict(_ context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{
		Allowed: true, Remaining: r.Policy.Limit() - r.Cost, Limit: r.Policy.Limit(),
		Reset: r.Now.Add(r.Policy.Period()), Reason: ratelimit.ReasonAllowed,
	}, nil
}

func TestSessionTokenPrepareAndExchangeComposeWithSelectedOpenAPI(t *testing.T) {
	f := newSessionTokenPrepareFixture(t)
	proofText := sessionTokenWireProof(t)
	proof, err := capability.ParseProof(proofText, capability.DefaultLimits())
	if err != nil {
		t.Fatal("cannot parse syntax-only transport proof", err)
	}
	prepareCalls, exchangeCalls := 0, 0
	f.config.Prepare = func(context.Context, SessionTokenPrepareHTTPInput) (SessionTokenPrepareHTTPResult, error) {
		prepareCalls++
		return SessionTokenPrepareHTTPResult{
			Proof: proof, GrantID: sessionTokenWireGrantID, ExpiresAt: f.config.Now().Add(time.Minute),
			Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted, CommandID: sessionTokenWireCommandID},
		}, nil
	}
	prepare, err := NewSessionTokenPrepareFeature(t.Context(), f.config)
	if err != nil {
		t.Fatal("cannot select preparation", err)
	}
	exchange, err := NewSessionTokenFeature(t.Context(), SessionTokenFeatureConfig{
		Sessions: f.config.Sessions, Rate: f.config.Rate, Network: f.config.Network,
		SessionCookie: f.config.SessionCookie, Origin: f.config.Origin, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration,
		Exchange: func(ctx context.Context, in SessionTokenHTTPInput) (SessionTokenHTTPResult, error) {
			exchangeCalls++
			if in.ProofCommandID != sessionTokenWireCommandID || in.GrantID != sessionTokenWireGrantID {
				t.Error("exchange changed preparation custody IDs")
			}
			if err := in.Proof.Transfer(ctx, func(_ context.Context, raw []byte) error {
				if string(raw) != proofText {
					t.Error("exchange changed the prepared proof")
				}
				return nil
			}); err != nil {
				t.Error("exchange lost prepared proof custody", err)
			}
			// The existing port can acknowledge history without constructing a
			// native issuer or claiming JWT issuance in this transport witness.
			return SessionTokenHTTPResult{Completion: oauth.Completion{
				Outcome: identity.CommitOutcomeCommitted, CommandID: sessionTokenWireCommandID, Replayed: true,
			}}, nil
		},
	})
	if err != nil {
		t.Fatal("cannot select exchange", err)
	}
	selected, err := identityhttp.NewFeature(identityhttp.FeatureConfig{
		ID: "oauth-server/oidc", Operations: append(prepare.Operations(), exchange.Operations()...),
	})
	if err != nil {
		t.Fatal("cannot combine the selected owner's contributions", err)
	}
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
		Shared: sessionTokenRouterRates{}, Namespace: "session-token-router-metadata", Now: f.config.Now,
		MaximumDuration: time.Second, EmergencyMaximumKeys: 1,
		Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
			t.Error("ordinary metadata request used emergency admission")
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	documentConfig := identityhttp.DocumentConfig{Title: "Private session transport", Version: "1"}
	_, snapshot, err := identityhttp.NewDocumentedMetadataHandler(t.Context(), documentConfig,
		identityhttp.MetadataConfig{Public: true, Network: f.config.Network, Rate: rate, MaximumDuration: time.Second},
		identityhttp.FeatureServices{Features: []identityhttp.Feature{selected}})
	if err != nil {
		t.Fatal("cannot select the matching metadata endpoint", err)
	}
	router, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: f.config.Network, HandlerTimeout: 3 * time.Second, Document: documentConfig,
	}, snapshot.Operations(), nil)
	if err != nil {
		t.Fatal("actual router rejected preparation and exchange composition", err)
	}

	prepared := sessionTokenPrepareServe(t, router, f.request("{}"), http.StatusOK,
		"completion", "proof", "proof_command_id", "grant_id", "expires_at")
	sessionTokenPrepareAssertCompletion(t, prepared["completion"], "committed", false)
	var expires time.Time
	if json.Unmarshal(prepared["expires_at"], &expires) != nil || !expires.Equal(f.config.Now().Add(time.Minute)) {
		t.Fatal("router changed the original proof expiry")
	}
	body, err := json.Marshal(map[string]json.RawMessage{
		"proof": prepared["proof"], "proof_command_id": prepared["proof_command_id"], "grant_id": prepared["grant_id"],
	})
	if err != nil {
		t.Fatal(err)
	}
	request := f.request(string(body))
	request.URL.Path, request.RequestURI = sessionTokenPath, sessionTokenPath
	request.Header.Set("Idempotency-Key", "original-session-token-exchange")
	historical := sessionTokenPrepareServe(t, router, request, http.StatusOK, "completion")
	sessionTokenPrepareAssertCompletion(t, historical["completion"], "committed", true)
	if prepareCalls != 1 || exchangeCalls != 1 || f.sessions.calls != 2 || f.rates.calls != 2 {
		t.Fatal("router omitted or duplicated selected private-session admission")
	}

	metadata := httptest.NewRequest(http.MethodGet, "https://tenant.example/openapi.json", nil)
	metadata.RequestURI = "/openapi.json"
	metadata.RemoteAddr = "198.51.100.7:1234"
	w := httptest.NewRecorder()
	router.ServeHTTP(w, metadata)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), document.JSON()) ||
		!bytes.Equal(document.JSON(), snapshot.JSON()) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("selected OpenAPI endpoint differs from the actual router snapshot", w.Code)
	}
	var published struct {
		Paths      map[string]map[string]sessionTokenRouterOperation `json:"paths"`
		Components struct {
			SecuritySchemes map[string]struct{ Type, In, Name string } `json:"securitySchemes"`
		} `json:"components"`
	}
	if json.Unmarshal(w.Body.Bytes(), &published) != nil || len(published.Paths) != 3 || len(published.Components.SecuritySchemes) != 2 {
		t.Fatal("published document changed the selected route or cookie-scheme set")
	}
	if published.Paths["/openapi.json"]["get"].OperationID != "identity.openapi.document" {
		t.Fatal("published document omitted its selected metadata operation")
	}
	for _, variant := range []struct {
		path, operation, scheme string
		request, first          []string
	}{
		{sessionTokenPreparePath, sessionTokenPrepareOperation, "PrivateSessionTokenPrepareCookie", []string{}, []string{"completion", "proof", "proof_command_id", "grant_id", "expires_at"}},
		{sessionTokenPath, sessionTokenOperation, "PrivateSessionTokenCookie", []string{"proof", "proof_command_id", "grant_id"}, []string{"completion", "access_token", "token_type", "expires_at", "scopes"}},
	} {
		op := published.Paths[variant.path]["post"]
		if op.OperationID != variant.operation || len(op.Security) != 1 || len(op.Security[0]) != 1 || op.Security[0][variant.scheme] == nil {
			t.Fatal("published private operation changed its identity or cookie requirement", variant.path)
		}
		scheme := published.Components.SecuritySchemes[variant.scheme]
		if scheme.Type != "apiKey" || scheme.In != "cookie" || scheme.Name != "__Host-selected_session" {
			t.Fatal("published private operation changed the selected cookie scheme", variant.path)
		}
		sessionTokenRouterAssertClosed(t, op.RequestBody.Content["application/json"].Schema, variant.request)
		success := op.Responses["200"].Content["application/json"].Schema
		if len(success.OneOf) != 2 {
			t.Fatal("published success omitted first-delivery or historical variant", variant.path)
		}
		for i, fields := range [][]string{variant.first, {"completion"}} {
			sessionTokenRouterAssertClosed(t, success.OneOf[i], fields)
			completion := success.OneOf[i].Properties["completion"]
			sessionTokenRouterAssertClosed(t, completion, []string{"outcome", "command_id", "replayed"})
			if string(completion.Properties["outcome"].Const) != `"committed"` || string(completion.Properties["replayed"].Const) != []string{"false", "true"}[i] {
				t.Fatal("published success variants changed acknowledged completion semantics", variant.path)
			}
		}
	}
}

type sessionTokenRouterSchema struct {
	Type                 string                              `json:"type"`
	AdditionalProperties *bool                               `json:"additionalProperties"`
	Required             []string                            `json:"required"`
	Properties           map[string]sessionTokenRouterSchema `json:"properties"`
	OneOf                []sessionTokenRouterSchema          `json:"oneOf"`
	Const                json.RawMessage                     `json:"const"`
}

type sessionTokenRouterContent struct {
	Content map[string]struct {
		Schema sessionTokenRouterSchema `json:"schema"`
	} `json:"content"`
}

type sessionTokenRouterOperation struct {
	OperationID string                               `json:"operationId"`
	Security    []map[string][]string                `json:"security"`
	RequestBody sessionTokenRouterContent            `json:"requestBody"`
	Responses   map[string]sessionTokenRouterContent `json:"responses"`
}

func sessionTokenRouterAssertClosed(t *testing.T, schema sessionTokenRouterSchema, required []string) {
	t.Helper()
	if schema.Type != "object" || schema.AdditionalProperties == nil || *schema.AdditionalProperties ||
		!slices.Equal(schema.Required, required) || len(schema.Properties) != len(required) {
		t.Fatal("published JSON object changed its closed field set")
	}
	for _, field := range required {
		if _, present := schema.Properties[field]; !present {
			t.Fatal("published JSON object omitted required property", field)
		}
	}
}

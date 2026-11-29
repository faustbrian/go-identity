package scimhttp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

var _ scimhttp.ManagedConnectionTokenRevoker = (*scimpostgres.ManagedConnectionService)(nil)

const managedTokenRevokePath = "/v1/scim/connection-token-revoke"
const managedTokenRevokeToken = "AAAAAAAAAAAAAAAAAAAABQ"
const managedTokenRevokeBody = `{"connectionID":"` + managedConnection + `","expectedVersion":7,"tokenID":"` + managedTokenRevokeToken + `"}`

// Only native preparation/execution is doubled. The command is a real opaque
// value; this seam cannot establish native durability or bearer withdrawal.
type managedTokenRevokeOwner struct {
	command        identity.Command
	result         scimpostgres.ConnectionTokenRevokeResult
	preparations   []scimpostgres.ConnectionTokenRevokePreparationRequest
	requests       []scimpostgres.ConnectionTokenRevokeRequest
	contexts       []context.Context
	preparationErr error
	err            error
	afterPrepare   func()
	afterRevoke    func()
}

func (s *managedTokenRevokeOwner) observeContext(ctx context.Context) {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > time.Second || ctx.Err() != nil {
		panic("native revoke requires a live bounded request context")
	}
	s.contexts = append(s.contexts, ctx)
}

func (s *managedTokenRevokeOwner) PrepareConnectionTokenRevoke(ctx context.Context, request scimpostgres.ConnectionTokenRevokePreparationRequest) (identity.Command, error) {
	s.observeContext(ctx)
	s.preparations = append(s.preparations, request)
	if s.afterPrepare != nil {
		s.afterPrepare()
	}
	return s.command, s.preparationErr
}

func (s *managedTokenRevokeOwner) ConnectionTokenRevoke(ctx context.Context, request scimpostgres.ConnectionTokenRevokeRequest) (scimpostgres.ConnectionTokenRevokeResult, error) {
	s.observeContext(ctx)
	s.requests = append(s.requests, request)
	if s.afterRevoke != nil {
		s.afterRevoke()
	}
	return s.result, s.err
}

type managedTokenRevokeFixture struct {
	base   *managedCreateFixture
	config scimhttp.ManagedTokenRevokeConfig
	owner  *managedTokenRevokeOwner
}

func newManagedTokenRevokeFixture(t *testing.T) *managedTokenRevokeFixture {
	t.Helper()
	base := newManagedCreateFixture(t)
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := identity.FeatureOperation{Owner: "scim", OperationID: "scim.transport-test.token-revoke", SchemaID: "transport-test-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Operation: op,
		Binding:   identity.CommandBinding{CommandID: commandID, TenantID: managedTenant, UserID: managedActor, ActorID: managedActor, ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "transport-test", PolicyVersion: 1, CorrelationID: string(commandID), RecordID: managedConnection},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := &managedTokenRevokeOwner{command: command, result: scimpostgres.ConnectionTokenRevokeResult{Propagation: scim.Revoked}}
	return &managedTokenRevokeFixture{base: base, owner: owner, config: scimhttp.ManagedTokenRevokeConfig{Network: base.config.Network, Sessions: base.config.Sessions, Revoker: owner, AdminRate: base.config.AdminRate, Now: base.config.Now, MaximumDuration: time.Second}}
}

func (f *managedTokenRevokeFixture) router(t *testing.T) http.Handler {
	t.Helper()
	feature, err := scimhttp.NewManagedTokenRevokeFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, _ := protocolRouter(t, f.config.Network, operations)
	return handler
}

func (f *managedTokenRevokeFixture) request(body string) *http.Request {
	r := f.base.request(body)
	r.URL.Path = managedTokenRevokePath
	r.RequestURI = managedTokenRevokePath
	r.Header.Del("Idempotency-Key")
	return r
}

func TestManagedTokenRevokeWireAndCreateTokenIDPair(t *testing.T) {
	f := newManagedTokenRevokeFixture(t)
	create, err := scimhttp.NewManagedCreateFeatureWithTokenID(f.base.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	revoke, err := scimhttp.NewManagedTokenRevokeFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	ops := append(create.Operations(), revoke.Operations()...)
	h, document := protocolRouter(t, f.config.Network, ops)
	var wire struct {
		Paths map[string]struct {
			Post struct {
				RequestBody struct {
					Content map[string]struct {
						Schema json.RawMessage `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
				Responses map[string]struct {
					Content map[string]struct {
						Schema json.RawMessage `json:"schema"`
					} `json:"content"`
				} `json:"responses"`
			} `json:"post"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	const media = "application/json"
	compiler, err := jsonschema.NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	validate := func(definition json.RawMessage, body []byte, want bool) {
		t.Helper()
		schema, err := compiler.Compile(t.Context(), definition)
		if err != nil {
			t.Fatal(err)
		}
		result, err := schema.Validate(t.Context(), body)
		if err != nil || result.Valid != want {
			t.Fatalf("rendered SCIM contract validation: wanted valid=%t, err=%v", want, err)
		}
	}
	revokeWire := wire.Paths[managedTokenRevokePath].Post
	validate(revokeWire.RequestBody.Content[media].Schema, []byte(managedTokenRevokeBody), true)
	validate(revokeWire.RequestBody.Content[media].Schema, []byte(strings.Replace(managedTokenRevokeBody, `"tokenID":`, `"actor":"override","tokenID":`, 1)), false)
	revocation := managedServe(h, f.request(managedTokenRevokeBody))
	if revocation.Code != 200 {
		t.Fatalf("revoke status = %d", revocation.Code)
	}
	validate(revokeWire.Responses["200"].Content[media].Schema, revocation.Body.Bytes(), true)
	validate(revokeWire.Responses["200"].Content[media].Schema, []byte(`{"propagation":"pending"}`), false)

	f.base.owner.result.Bearer = authentication.NewBearerCredential("scim1." + managedConnection + "." + managedTokenRevokeToken + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	created := managedServe(h, f.base.request(managedCreateBody))
	var createdFields map[string]json.RawMessage
	if created.Code != 200 || json.Unmarshal(created.Body.Bytes(), &createdFields) != nil || string(createdFields["tokenID"]) != `"`+managedTokenRevokeToken+`"` {
		t.Fatal("configured Create did not pair token ID with the native bearer")
	}
	createSchema := wire.Paths[managedCreatePath].Post.Responses["200"].Content[media].Schema
	validate(createSchema, created.Body.Bytes(), true)
	delete(createdFields, "bearer")
	unpaired, err := json.Marshal(createdFields)
	if err != nil {
		t.Fatal(err)
	}
	validate(createSchema, unpaired, false)

	f.base.owner.result.Bearer = authentication.BearerCredential{}
	replayed := managedServe(h, f.base.request(managedCreateBody))
	if replayed.Code != 200 || strings.Contains(replayed.Body.String(), `"tokenID"`) || strings.Contains(replayed.Body.String(), `"bearer"`) {
		t.Fatal("Create replay disclosed token ID or bearer")
	}
	validate(createSchema, replayed.Body.Bytes(), true)
}

func FuzzManagedTokenRevokeClosedJSON(f *testing.F) {
	f.Add(managedTokenRevokeBody)
	f.Add(`{"expectedVersion":0,"tokenID":null}`)
	f.Add(`{"tokenID":"first","TokenID":"second"}`)
	f.Fuzz(func(t *testing.T, body string) {
		fixture := newManagedTokenRevokeFixture(t)
		feature, err := scimhttp.NewManagedTokenRevokeFeature(fixture.config)
		if err != nil {
			t.Fatal(err)
		}
		handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		w := managedServe(handler, fixture.request(body))
		switch w.Code {
		case 200:
			if len(fixture.owner.requests) != 1 || w.Body.String() != `{"propagation":"revoked"}` {
				t.Fatal("accepted body did not exercise exactly one confirmed native command")
			}
		case 400:
			if len(fixture.owner.preparations) != 0 || len(fixture.base.backend.requests) != 0 {
				t.Fatal("invalid body reached protected admission")
			}
		default:
			t.Fatalf("body escaped the bounded validation envelope: status %d", w.Code)
		}
	})
}

func TestManagedTokenRevokeTLSProjectsOnlyNativeRevokedAndPreservesPreparedIntent(t *testing.T) {
	f := newManagedTokenRevokeFixture(t)
	server := httptest.NewTLSServer(f.router(t))
	defer server.Close()
	client := server.Client()
	defer client.CloseIdleConnections()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+managedTokenRevokePath, strings.NewReader(managedTokenRevokeBody))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "tenant.example"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+f.base.base.token)
	r.AddCookie(&http.Cookie{Name: "session", Value: "ignored-ambient-cookie"})
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	wire, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	closeErr := response.Body.Close()
	if response.StatusCode != 200 || readErr != nil || closeErr != nil || string(wire) != `{"propagation":"revoked"}` {
		t.Fatalf("native committed propagation was not projected exactly: status %d", response.StatusCode)
	}
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Set-Cookie") != "" {
		t.Fatal("revoke response lost safe bearer-operation headers")
	}
	if len(f.owner.preparations) != 1 || len(f.owner.requests) != 1 || len(f.base.backend.requests) != 1 {
		t.Fatal("revoke did not reach preparation and execution after one real admin admission")
	}
	prepared, executed := f.owner.preparations[0], f.owner.requests[0]
	if prepared.Authentication.TenantID != managedTenant || prepared.Authentication.Bearer.Token() != f.base.base.token || prepared.ConnectionID != managedConnection || prepared.ExpectedVersion != 7 || prepared.TokenID != managedTokenRevokeToken {
		t.Fatal("preparation lost the exact authenticated token/version selection")
	}
	if executed.Authentication.TenantID != prepared.Authentication.TenantID || executed.Authentication.Bearer.Token() != prepared.Authentication.Bearer.Token() || executed.ConnectionID != prepared.ConnectionID || executed.ExpectedVersion != prepared.ExpectedVersion || executed.TokenID != prepared.TokenID || executed.Command != f.owner.command {
		t.Fatal("execution replaced prepared intent or the original opaque command")
	}
	if len(f.owner.contexts) != 2 || f.owner.contexts[0] != f.owner.contexts[1] {
		t.Fatal("preparation and execution escaped the same bounded request lifetime")
	}
}

func TestManagedTokenRevokeRejectsMalformedSelectionBeforeAdmissionOrNativeEffects(t *testing.T) {
	for _, body := range []string{
		"", `{`, `null`, `{}`, managedTokenRevokeBody + `{}`,
		strings.Replace(managedTokenRevokeBody, `"expectedVersion":7`, `"expectedVersion":7,"expectedVersion":7`, 1),
		strings.Replace(managedTokenRevokeBody, `"tokenID":`, `"TokenID":`, 1),
		strings.Replace(managedTokenRevokeBody, `"tokenID":`, `"unknown":true,"tokenID":`, 1),
		strings.Replace(managedTokenRevokeBody, managedConnection, "not-an-id", 1),
		strings.Replace(managedTokenRevokeBody, managedTokenRevokeToken, "AAAAAAAAAAAAAAAAAAAAAA", 1),
		strings.Replace(managedTokenRevokeBody, managedTokenRevokeToken, managedTokenRevokeToken+"=", 1),
		strings.Replace(managedTokenRevokeBody, `"expectedVersion":7`, `"expectedVersion":0`, 1),
		strings.Replace(managedTokenRevokeBody, `"expectedVersion":7`, `"expectedVersion":-1`, 1),
		strings.Replace(managedTokenRevokeBody, `"expectedVersion":7`, `"expectedVersion":7.0`, 1),
		strings.Replace(managedTokenRevokeBody, `"expectedVersion":7`, `"expectedVersion":"7"`, 1),
		strings.Replace(managedTokenRevokeBody, `"expectedVersion":7`, `"expectedVersion":null`, 1),
		strings.Replace(managedTokenRevokeBody, `"expectedVersion":7`, `"expectedVersion":18446744073709551615`, 1),
		strings.Replace(managedTokenRevokeBody, `"expectedVersion":7`, `"expectedVersion":18446744073709551616`, 1),
	} {
		t.Run(body, func(t *testing.T) {
			f := newManagedTokenRevokeFixture(t)
			w := managedServe(f.router(t), f.request(body))
			if w.Code != 400 || len(f.owner.preparations) != 0 || len(f.owner.requests) != 0 || len(f.base.backend.requests) != 0 {
				t.Fatalf("malformed selection reached admin/native effects: status %d", w.Code)
			}
		})
	}
}

func TestManagedTokenRevokeRejectsAlternateChannelsAndAmbientAuthentication(t *testing.T) {
	for _, mode := range []string{"query", "empty-query", "caller-key", "trailer", "duplicate-auth", "cookie-only", "inactive", "session-unavailable", "plaintext"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedTokenRevokeFixture(t)
			r := f.request(managedTokenRevokeBody)
			want := 400
			switch mode {
			case "query":
				r.URL.RawQuery = "tokenID=" + managedTokenRevokeToken
				r.RequestURI = r.URL.RequestURI()
			case "empty-query":
				r.URL.ForceQuery = true
				r.RequestURI = r.URL.RequestURI()
			case "caller-key":
				r.Header.Set("Idempotency-Key", "must-not-create-another-owner")
			case "trailer":
				r.Trailer = http.Header{"Authorization": []string{"Bearer forbidden-trailer"}}
			case "duplicate-auth":
				r.Header.Add("Authorization", "Bearer "+f.base.base.token)
			case "cookie-only":
				r.Header.Del("Authorization")
				r.AddCookie(&http.Cookie{Name: "session", Value: f.base.base.token})
				want = 401
			case "inactive":
				f.base.base.inactive = true
				want = 403
			case "session-unavailable":
				f.base.base.unavailable = true
				want = 503
			case "plaintext":
				r.TLS = nil
				want = 403
			}
			w := managedServe(f.router(t), r)
			if w.Code != want || len(f.owner.preparations) != 0 || len(f.owner.requests) != 0 || len(f.base.backend.requests) != 0 {
				t.Fatalf("forbidden channel/auth reached admin/native effects: status %d want %d", w.Code, want)
			}
			if strings.Contains(w.Body.String(), f.base.base.token) {
				t.Fatal("denial disclosed administrator bearer")
			}
		})
	}
}

func TestManagedTokenRevokeWithholdsSuccessForNativeUncertaintyAndUnselectedPropagation(t *testing.T) {
	for _, mode := range []string{"prepare-unknown", "prepare-error", "empty-command", "execute-unknown", "execute-error", "zero", "already-revoked", "pending", "unknown", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedTokenRevokeFixture(t)
			wantExecute := 1
			switch mode {
			case "prepare-unknown":
				f.owner.preparationErr = identity.UnknownCommitError{}
				wantExecute = 0
			case "prepare-error":
				f.owner.preparationErr = errors.New("private native preparation diagnostic")
				wantExecute = 0
			case "empty-command":
				f.owner.command = identity.Command{}
				wantExecute = 0
			case "execute-unknown":
				f.owner.err = identity.UnknownCommitError{}
			case "execute-error":
				f.owner.err = errors.New("private native execution diagnostic")
			case "zero":
				f.owner.result.Propagation = 0
			case "already-revoked":
				f.owner.result.Propagation = scim.AlreadyRevoked
			case "pending":
				f.owner.result.Propagation = scim.PropagationPending
			case "unknown":
				f.owner.result.Propagation = scim.Unknown
			case "invalid":
				f.owner.result.Propagation = scim.TokenRevocation(255)
			}
			w := managedServe(f.router(t), f.request(managedTokenRevokeBody))
			if w.Code != 503 || strings.Contains(w.Body.String(), `"propagation"`) || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), f.base.base.token) || len(f.owner.preparations) != 1 || len(f.owner.requests) != wantExecute {
				t.Fatalf("uncertain/unselected native outcome became success or escaped redaction: status %d", w.Code)
			}
		})
	}
}

func TestManagedTokenRevokeWithholdsSuccessWhenRequestOrSessionExpires(t *testing.T) {
	for _, stage := range []string{"cancel-before-request", "cancel-after-prepare", "cancel-after-revoke", "expire-after-prepare", "expire-after-revoke"} {
		t.Run(stage, func(t *testing.T) {
			f := newManagedTokenRevokeFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := f.request(managedTokenRevokeBody).WithContext(ctx)
			now := f.config.Now()
			elapsed := time.Duration(0)
			f.config.Now = func() time.Time { return now.Add(elapsed) }
			wantPrepare, wantExecute := 1, 1
			switch stage {
			case "cancel-before-request":
				cancel()
				wantPrepare, wantExecute = 0, 0
			case "cancel-after-prepare":
				f.owner.afterPrepare = cancel
				wantExecute = 0
			case "cancel-after-revoke":
				f.owner.afterRevoke = cancel
			case "expire-after-prepare":
				f.owner.afterPrepare = func() { elapsed = 21 * time.Second }
				wantExecute = 0
			case "expire-after-revoke":
				f.owner.afterRevoke = func() { elapsed = 21 * time.Second }
			}
			w := managedServe(f.router(t), r)
			if w.Code != 503 || strings.Contains(w.Body.String(), `"propagation"`) || len(f.owner.preparations) != wantPrepare || len(f.owner.requests) != wantExecute {
				t.Fatalf("expired authority/context returned success or crossed another native boundary: status %d", w.Code)
			}
		})
	}
}

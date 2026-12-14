//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	scim "github.com/faustbrian/go-scim"
)

func TestReferencePostgresSCIMManagedTokenRevokeCookieHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedRead: true,
		scimManagedCreate: true, scimManagedTokenRevoke: true, scimManagedTokenRevokeCookie: true,
		scimManagedUsersList: true, scimManagedUsersGet: true, scimManagedUsersCreate: true,
	})
}

func proveReferenceSCIMManagedTokenRevokeCookieHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, document []byte) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	policy := c.HTTPManagedSCIMCreate.Authorization.(*referenceManagedTokenRevokePolicy)
	policy.base.mu.Lock()
	policy.base.actor = human.user
	policy.base.mu.Unlock()
	provisioning := c.HTTPManagedSCIMCreate.Provisioning
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{
		TenantID: otpTenant, PolicyNamespace: provisioning.AuthorityNamespace, SubjectID: authorization.SubjectID(provisioning.ActorID),
	}, time.Second); err != nil {
		t.Fatal("initialize actual managed provisioning authority", err)
	}
	cookie, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil || len(cookies) != 1 || cookies[0].Name != cookie.Name || csrf == "" {
		t.Fatal("cookie revocation requires the original browser session and synchronizer")
	}
	external := os.Getenv("IDENTITYTEST_REFERENCE_SCIM_MANAGED_TOKEN_REVOKE_COOKIE_BINARY")
	if external != "" && (origin != base || !referenceAdminInventoryLoopbackOrigin(origin) || cookies[0].Raw == "") {
		t.Fatal("external cookie revocation requires the original verified loopback browser fixture")
	}
	var peerCertificate []byte
	const route = "/v1/scim/connection-token-revoke"
	var discovery struct {
		Paths map[string]map[string]struct {
			OperationID string                `json:"operationId"`
			Security    []map[string][]string `json:"security"`
			Parameters  []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
			} `json:"parameters"`
		} `json:"paths"`
		Components struct {
			SecuritySchemes map[string]struct {
				Type string `json:"type"`
				In   string `json:"in"`
				Name string `json:"name"`
			} `json:"securitySchemes"`
		} `json:"components"`
	}
	if json.Unmarshal(document, &discovery) != nil {
		t.Fatal("decode selected Reference OpenAPI")
	}
	operation := discovery.Paths[route]["post"]
	if len(discovery.Paths[route]) != 1 || operation.OperationID != "identity.scim.connection-token-revoke" || len(operation.Security) != 1 || len(operation.Security[0]) != 1 {
		t.Fatal("Reference did not discover exactly the canonical selected token-revoke operation")
	}
	for name := range operation.Security[0] {
		scheme := discovery.Components.SecuritySchemes[name]
		if scheme.Type != "apiKey" || scheme.In != "cookie" || scheme.Name != cookie.Name {
			t.Fatal("selected token revocation did not discover the actual original session cookie")
		}
	}
	headers := map[string]bool{"Origin": false, "X-CSRF-Token": false}
	for _, parameter := range operation.Parameters {
		if _, ok := headers[parameter.Name]; !ok || parameter.In != "header" || !parameter.Required {
			t.Fatal("selected token revocation advertised another request authority channel")
		}
		headers[parameter.Name] = true
	}
	if len(operation.Parameters) != 2 || !headers["Origin"] || !headers["X-CSRF-Token"] {
		t.Fatal("selected token revocation omitted original Origin or synchronizer custody")
	}
	secrets := []string{cookies[0].Value, csrf}
	call := func(method, path, bearer string, body []byte, want int, changes ...func(*http.Request)) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		provisioningRequest := strings.HasPrefix(path, "/scim/v2/")
		if len(body) != 0 {
			media := "application/json"
			if provisioningRequest {
				media = "application/scim+json"
			}
			request.Header.Set("Content-Type", media)
		}
		for _, change := range changes {
			change(request)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed cookie token-revoke HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != want || readErr != nil || closeErr != nil || len(wire) > 1<<20 {
			t.Fatalf("managed cookie token-revoke HTTPS: status %d want %d; cleanup %v/%v", response.StatusCode, want, readErr, closeErr)
		}
		if external != "" && len(peerCertificate) == 0 {
			if response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 ||
				len(response.TLS.VerifiedChains[0]) == 0 || response.TLS.VerifiedChains[0][0] == nil {
				t.Fatal("external cookie revocation requires a verified loopback peer")
			}
			peer := response.TLS.VerifiedChains[0][0]
			if len(peer.Raw) == 0 || peer.VerifyHostname("127.0.0.1") != nil {
				t.Fatal("external cookie revocation requires the original loopback peer certificate")
			}
			peerCertificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Raw})
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			response.Header.Get("Set-Cookie") != "" || (response.Header.Get("Location") != "") != (want == http.StatusCreated) ||
			(response.Header.Get("Content-Type") == "application/scim+json") != provisioningRequest {
			t.Fatal("cookie revocation changed cache, original session, Location or media custody")
		}
		for _, secret := range secrets {
			if bytes.Contains(wire, []byte(secret)) || bytes.Contains(document, []byte(secret)) {
				t.Fatal("Reference response or discovery disclosed a retained credential")
			}
		}
		return wire
	}
	marshal := func(value any) []byte {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	type issuedConnection struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
		Bearer     string                         `json:"bearer"`
		TokenID    scim.TokenID                   `json:"tokenID"`
	}
	type userDocument struct {
		ID       string `json:"id"`
		UserName string `json:"userName"`
	}
	var issued [2]issuedConnection
	var users [2]userDocument
	for index, provider := range []string{"reference-cookie-revoke-target", "reference-cookie-revoke-sibling"} {
		input := marshal(map[string]any{
			"organizationID": source.config.Scope.OrganizationID, "providerID": provider,
			"mappings": []scimhttp.ManagedMappingView{{Source: "userName", Target: provisioning.UserNameField, Writable: true}},
		})
		wire := call(http.MethodPost, "/v1/scim/connection-create", human.auth.Bearer.Token(), input, http.StatusOK, func(r *http.Request) {
			r.Header.Set("Idempotency-Key", "reference-cookie-revoke-create-"+provider)
		})
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &issued[index]) != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 3 ||
			issued[index].Bearer == "" || issued[index].TokenID == "" || issued[index].Connection.ConnectionID == "" || issued[index].Connection.Version != 1 ||
			issued[index].Connection.TenantID != otpTenant || issued[index].Connection.OrganizationID != source.config.Scope.OrganizationID ||
			issued[index].Connection.ProviderID != scim.ProviderID(provider) {
			t.Fatal("genuine Create did not disclose its exact original bearer and nonsecret token ID")
		}
		if _, err := scim.ParseTokenID(string(issued[index].TokenID)); err != nil {
			t.Fatal("Create did not return a native token ID", err)
		}
		secrets = append(secrets, issued[index].Bearer)
		userInput := marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": provider})
		userWire := call(http.MethodPost, "/scim/v2/Users", issued[index].Bearer, userInput, http.StatusCreated)
		if json.Unmarshal(userWire, &users[index]) != nil || users[index].ID == "" || users[index].UserName != provider {
			t.Fatal("each genuine issued bearer must provision its own ordinary User")
		}
	}
	if issued[0].TokenID == issued[1].TokenID || issued[0].Bearer == issued[1].Bearer || issued[0].Connection.ConnectionID == issued[1].Connection.ConnectionID {
		t.Fatal("target and sibling must have independent native credential identities")
	}
	readConnection := func(index int, version uint64) {
		t.Helper()
		want := issued[index].Connection
		want.Version = version
		wire := call(http.MethodGet, "/v1/scim/connection-get?connectionID="+string(want.ConnectionID), human.auth.Bearer.Token(), nil, http.StatusOK)
		var got scimhttp.ManagedConnectionView
		if json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, want) || bytes.Contains(wire, []byte(`"tokenID"`)) {
			t.Fatal("administrator read changed original connection metadata or credential redaction")
		}
	}
	readUser := func(index int, wantStatus int) {
		t.Helper()
		wire := call(http.MethodGet, "/scim/v2/Users/"+url.PathEscape(users[index].ID), issued[index].Bearer, nil, wantStatus)
		if wantStatus == http.StatusOK {
			var got userDocument
			if json.Unmarshal(wire, &got) != nil || got != users[index] {
				t.Fatal("ordinary provisioning lost the original sibling User")
			}
		}
	}
	type sessionSnapshot struct {
		Session session.SessionSpec
		CSRF    session.CSRFStateSpec
	}
	snapshot := func() sessionSnapshot {
		t.Helper()
		token, err := session.ParseToken(cookies[0].Value)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil {
			t.Fatal("original browser session is no longer current", err)
		}
		record, err := current.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		state, err := current.Session.CSRFState().Bindings()
		if err != nil {
			t.Fatal("original browser lost its stored synchronizer", err)
		}
		return sessionSnapshot{Session: record, CSRF: state}
	}
	before := snapshot()
	readConnection(0, 1)
	readConnection(1, 1)
	readUser(0, http.StatusOK)
	readUser(1, http.StatusOK)
	input := marshal(map[string]any{"connectionID": issued[0].Connection.ConnectionID, "expectedVersion": uint64(1), "tokenID": issued[0].TokenID})
	assertWithdrawal := func() {
		t.Helper()
		readUser(0, http.StatusUnauthorized)
		readUser(1, http.StatusOK)
		readConnection(0, 2)
		readConnection(1, 1)
	}
	if external != "" {
		fixture := struct {
			Origin, Certificate, SigninSetCookie, CookieName, CSRF, ConnectionID, TokenID string
			SameSite                                                                      int
			ExpectedVersion                                                               uint64
		}{
			Origin: origin, Certificate: string(peerCertificate), SigninSetCookie: cookies[0].Raw,
			CookieName: cookie.Name, CSRF: csrf, SameSite: int(cookie.SameSite),
			ConnectionID: string(issued[0].Connection.ConnectionID), TokenID: string(issued[0].TokenID),
			ExpectedVersion: 1,
		}
		runExternalAdminConsumer(t, ctx, external, fixture, "TestReferenceSCIMManagedTokenRevokeCookieLoopback",
			"IDENTITYTEST_REFERENCE_SCIM_MANAGED_TOKEN_REVOKE_COOKIE_STDIN",
			"identitytest SCIM managed token revoke cookie verified", "reference_scim_token_revoke_cookie_test.go:")
		assertWithdrawal()
	} else {
		for range 2 {
			wire := call(http.MethodPost, route, "", input, http.StatusOK, func(r *http.Request) {
				r.AddCookie(cookies[0])
				r.Header.Set("Origin", origin)
				r.Header.Set("X-CSRF-Token", csrf)
			})
			if !bytes.Equal(wire, []byte(`{"propagation":"revoked"}`)) {
				t.Fatal("original cookie revocation and exact retry must return only committed revoked propagation")
			}
			assertWithdrawal()
		}
	}
	if !reflect.DeepEqual(before, snapshot()) {
		t.Fatal("named token revocation or retry changed the original browser session or synchronizer")
	}
}

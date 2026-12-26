package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
)

func TestBaselineRegistrationPolicyIsOwnerAndTenantBound(t *testing.T) {
	selected, err := baselineAuthorization(options{registrationOwner: "local-baseline-oauth"})
	if err != nil {
		t.Fatal(err)
	}
	unselected, err := baselineAuthorization(options{})
	if err != nil {
		t.Fatal(err)
	}
	request := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: baselineTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "local-baseline-oauth"}, Action: "identity.oauth-server.dynamic-register", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.oauth-server.dynamic-register"}}}
	if decision, err := selected.Decide(t.Context(), request); err != nil || decision.Outcome != authorization.Allow {
		t.Fatal("selected initial-token protocol admission denied")
	}
	if decision, err := unselected.Decide(t.Context(), request); err != nil || decision.Outcome != authorization.Deny {
		t.Fatal("unselected registration protocol admitted")
	}
	for _, change := range []func(*authorization.DecisionContext){
		func(c *authorization.DecisionContext) { c.Request.Tenant = "other-tenant" },
		func(c *authorization.DecisionContext) { c.Request.Subject.ID = "other-platform" },
		func(c *authorization.DecisionContext) { c.Request.Subject.Kind = authorization.SubjectUser },
		func(c *authorization.DecisionContext) { c.Request.Action = "identity.oauth-server.client-create" },
		func(c *authorization.DecisionContext) { c.Request.Resource.ID = "identity.user.create" },
	} {
		other := request
		change(&other)
		if decision, err := selected.Decide(t.Context(), other); err != nil || decision.Outcome != authorization.Deny {
			t.Fatal("registration expanded actor, tenant or management authority")
		}
	}
}

func registrationInputFixture(t *testing.T) registrationInputs {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("fixture key unavailable")
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal("fixture key encoding unavailable")
	}
	token := func() string {
		value, err := oauth.NewToken()
		if err != nil {
			t.Fatal("fixture token unavailable")
		}
		wire, err := value.Reveal()
		if err != nil {
			t.Fatal("fixture token custody unavailable")
		}
		return wire
	}
	keys := make(map[string]registrationKey)
	for _, name := range []string{"token", "intent", "request", "subject"} {
		var value registrationKey
		if _, err := rand.Read(value[:]); err != nil {
			t.Fatal("fixture entropy unavailable")
		}
		keys[name] = value
	}
	return registrationInputs{
		Owner: "local-baseline-oauth", Environment: "local-capture", Resource: "https://127.0.0.1:9443",
		Redirects: []string{"https://127.0.0.1:8443/client/callback"}, Scopes: []string{"identity:read"}, AllowedScopes: []string{"identity:read"}, PolicyVersion: 1,
		ConfiguredClientID: "local-configured", ConfiguredClientSecret: token(), InitialAccessToken: token(),
		SigningKeyID: "local-oauth-key", SigningKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})),
		Keys: keys, ExpiresAt: time.Now().UTC().Add(5 * time.Minute).Truncate(time.Microsecond),
	}
}

func TestBaselineRegistrationSelectsTheNativePublicRouteWithoutProvisioning(t *testing.T) {
	// The default (JWT) and opaque access formats both compose the issuer.
	for _, format := range []string{"", "opaque"} {
		t.Run("access-format-"+format, func(t *testing.T) { proveBaselineRegistrationSelection(t, format) })
	}
}

func proveBaselineRegistrationSelection(t *testing.T, format string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	directory := filepath.Join(t.TempDir(), "baseline")
	var output bytes.Buffer
	if err := runBaseline(ctx, []string{"init", "--local-capture", "--directory", directory}, &output); err != nil {
		t.Fatal(err)
	}
	secrets, err := loadCredentials(directory, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	input := registrationInputFixture(t)
	input.AccessFormat = format
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal("fixture encoding unavailable")
	}
	path := filepath.Join(directory, "oauth.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: "host=127.0.0.1 port=1 user=unused dbname=unused sslmode=disable search_path=public", MaxConns: 4, StartupPolicy: database.StartupLazy})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pool.Shutdown(context.Background()); err != nil {
			t.Error("lazy pool shutdown", err)
		}
	}()
	selected, err := parseOptions([]string{"serve", "--local-capture", "--directory", directory, "--dsn-file", "private-dsn", "--oauth-registration-file", path})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := buildBaseline(ctx, selected, secrets, pool, untouchedSender{})
	if err != nil {
		t.Fatal("selected public issuer construction failed", err)
	}
	defer graph.close(context.Background())
	found := false
	for _, operation := range graph.server.OpenAPI().Operations() {
		found = found || operation.Record.OperationID == "identity.oauth-server.dynamic-register"
	}
	if !found {
		t.Fatal("selected executable exposes no native registration route")
	}
	if graph.server.Readiness(ctx).Ready {
		t.Fatal("construction provisioned or admitted an unmigrated issuer")
	}
}

func TestBaselineRegistrationLoadsOnlyBoundedPrivateOriginalInputs(t *testing.T) {
	input := registrationInputFixture(t)
	path := filepath.Join(t.TempDir(), "oauth.json")
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal("fixture encoding unavailable")
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadRegistrationInputs(path)
	if err != nil || loaded.InitialAccessToken != input.InitialAccessToken || loaded.Keys["token"] != input.Keys["token"] {
		t.Fatal("private original registration custody was rejected or replaced")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRegistrationInputs(path); err == nil {
		t.Fatal("public-readable custody accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, []byte(" {}")...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRegistrationInputs(path); err == nil {
		t.Fatal("trailing input accepted")
	}
	if err := os.WriteFile(path, make([]byte, 32769), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRegistrationInputs(path); err == nil {
		t.Fatal("unbounded custody accepted")
	}
}

func TestBaselineRegistrationRejectsNonExactOriginalKeySequences(t *testing.T) {
	input := registrationInputFixture(t)
	original, err := json.Marshal(input)
	if err != nil {
		t.Fatal("fixture encoding unavailable")
	}
	t.Run("valid_control", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "oauth.json")
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		loaded, err := loadRegistrationInputs(path)
		if err != nil || loaded.Keys["token"] != input.Keys["token"] || loaded.InitialAccessToken != input.InitialAccessToken {
			t.Fatal("valid original key sequence rejected or altered")
		}
	})
	for _, test := range []struct {
		name     string
		sequence any
	}{
		{name: "short", sequence: registrationByteSequence(31)},
		{name: "long", sequence: registrationByteSequence(33)},
		{name: "negative", sequence: append([]any{-1}, registrationByteSequence(31)...)},
		{name: "overflow", sequence: append([]any{256}, registrationByteSequence(31)...)},
		{name: "fractional", sequence: append([]any{1.5}, registrationByteSequence(31)...)},
		{name: "null_byte", sequence: append([]any{nil}, registrationByteSequence(31)...)},
		{name: "base64_string", sequence: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="},
	} {
		t.Run(test.name, func(t *testing.T) {
			var document map[string]json.RawMessage
			if json.Unmarshal(original, &document) != nil {
				t.Fatal("fixture document unavailable")
			}
			var keys map[string]json.RawMessage
			if json.Unmarshal(document["keys"], &keys) != nil {
				t.Fatal("fixture keys unavailable")
			}
			keys["token"], err = json.Marshal(test.sequence)
			if err != nil {
				t.Fatal("fixture key sequence unavailable")
			}
			document["keys"], err = json.Marshal(keys)
			if err != nil {
				t.Fatal("fixture keys encoding unavailable")
			}
			raw, err := json.Marshal(document)
			if err != nil {
				t.Fatal("fixture document encoding unavailable")
			}
			path := filepath.Join(t.TempDir(), "oauth.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadRegistrationInputs(path); err == nil {
				t.Fatal("malformed original key sequence accepted")
			}
		})
	}
}

func registrationByteSequence(length int) []any {
	sequence := make([]any, length)
	for index := range sequence {
		sequence[index] = index + 1
	}
	return sequence
}

func TestBaselineRegistrationDefaultsToJWTAccess(t *testing.T) {
	const origin = "https://baseline.example"
	for selected, want := range map[string]struct {
		format oauth.AccessFormat
		jwks   string
	}{
		"":       {oauth.AccessFormatJWT, origin + "/.well-known/jwks.json"},
		"jwt":    {oauth.AccessFormatJWT, origin + "/.well-known/jwks.json"},
		"opaque": {oauth.AccessFormatOpaque, ""},
	} {
		format, jwks, ok := baselineAccessFormat(selected, origin)
		if !ok || format != want.format || jwks != want.jwks {
			t.Fatal("baseline access format selection", selected, format, jwks)
		}
	}
	for _, refused := range []string{"JWT", "at+jwt", "none", " opaque"} {
		if _, _, ok := baselineAccessFormat(refused, origin); ok {
			t.Fatal("baseline accepted an unknown access format", refused)
		}
	}
}

func TestBaselineSigningHoldsKeyOnlyForJWTAndRedactsIt(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if opaque := newBaselineSigning("kid-1", key, oauth.AccessFormatOpaque); opaque.jwt || opaque.key != nil || opaque.kid != "" {
		t.Fatal("opaque access kept the signing key")
	}
	signing := newBaselineSigning("kid-1", key, oauth.AccessFormatJWT)
	if !signing.jwt || signing.key != key || signing.kid != "kid-1" {
		t.Fatal("JWT access dropped the signing key")
	}
	// The scalar is read through crypto/ecdh, never the deprecated field; a
	// leak would show it as hex or decimal digits, or as its raw bytes.
	private, err := key.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	scalar := private.Bytes()
	secrets := []string{hex.EncodeToString(scalar), new(big.Int).SetBytes(scalar).String(), string(scalar)}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x"} {
		text := fmt.Sprintf(verb, signing)
		if !strings.Contains(text, "[redacted]") {
			t.Fatal("baseline signing formatting was not redacted", verb)
		}
		for _, secret := range secrets {
			if strings.Contains(text, secret) {
				t.Fatal("baseline signing formatting leaked the key", verb)
			}
		}
	}
}

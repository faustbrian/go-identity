package sessionhttp_test

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestCompanionCacheWireMatchesSelectedGETAndNativeSignout(t *testing.T) {
	for _, synchronizer := range []bool{false, true} {
		for _, selected := range []bool{false, true} {
			name := "off"
			if selected {
				name = "selected"
			}
			if synchronizer {
				name += "/synchronizer"
			}
			t.Run(name, func(t *testing.T) {
				f := newLogout(t, session.CredentialCookie)
				if synchronizer {
					cookie, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-selected_csrf", SameSite: http.SameSiteLaxMode})
					if err != nil {
						t.Fatal(err)
					}
					f.config.CSRFCookie = &cookie
				}
				const companionName = "__Host-selected_cache"
				if selected {
					keys, err := keyring.New(map[string][]byte{"private-wire-key-reference": make([]byte, 32)})
					if err != nil {
						t.Fatal(err)
					}
					crypto, err := envelope.NewService(keys)
					if err != nil {
						t.Fatal(err)
					}
					cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: companionName, SameSite: http.SameSiteLaxMode})
					if err != nil {
						t.Fatal(err)
					}
					f.config.CompanionCache = &sessionhttp.GetCookieCacheConfig{
						Envelope: crypto, Cookie: cookie, MaximumCookieBytes: 3800,
						Codec: session.EncryptedCacheConfig{Issuer: "private-wire-issuer", Environment: "private-wire-environment", DeploymentEpoch: 17, KeyReference: "private-wire-key-reference", MaximumAge: time.Minute, MaximumBytes: 32768},
					}
				}
				feature, err := sessionhttp.NewFeature(f.config)
				if err != nil {
					t.Fatal(err)
				}
				operations := feature.Operations()
				if len(operations) != 2 || f.calls.Load() != 0 || f.executions != 0 {
					t.Fatal("wire composition changed the operation inventory or performed owner IO")
				}
				transport := identityhttp.TransportPolicy{
					Network: f.config.Network, HandlerTimeout: time.Second,
					Document: identityhttp.DocumentConfig{Title: "Session", Version: "1"},
				}
				_, document, err := identityhttp.NewRouter(transport, operations, nil)
				if err != nil || len(document.Operations()) != 2 || f.calls.Load() != 0 || f.executions != 0 {
					t.Fatal("companion profile could not build the real OpenAPI router without owner IO", err)
				}
				for i, operation := range operations {
					var wire struct {
						OperationID string                `json:"operationId"`
						Description string                `json:"description"`
						Security    []map[string][]string `json:"security"`
						Parameters  []struct {
							Name, In, Description string
							Required              bool
							Content               map[string]struct {
								Schema struct {
									Type      string
									MaxLength int
								}
							}
						} `json:"parameters"`
						Responses map[string]struct {
							Headers map[string]struct {
								Description string
								Required    bool
								Schema      struct {
									Type      string
									MaxLength int
								}
							}
						} `json:"responses"`
					}
					if operation.Wire == nil || json.Unmarshal(operation.Wire.Definition, &wire) != nil {
						t.Fatal("selected session operation omitted valid wire metadata")
					}
					for _, private := range []string{string(f.config.TrustedOrigins[0]), "private-wire-issuer", "private-wire-environment", "private-wire-key-reference", f.wire, f.csrf} {
						if strings.Contains(string(operation.Wire.Definition), private) {
							t.Fatal("wire metadata disclosed private deployment or credential custody")
						}
					}
					if wire.OperationID != operation.Record.OperationID || !reflect.DeepEqual(wire.Security, []map[string][]string{{}, {"SessionCookie": {}}}) {
						t.Fatal("companion selection changed original security requirements or operation identity")
					}
					setCookie, emitsCookie := wire.Responses["200"].Headers["Set-Cookie"]
					if i == 0 {
						if wire.OperationID != "identity.session.get" || emitsCookie != selected || len(operation.Wire.SecuritySchemes) != 1 || operation.Wire.SecuritySchemes[0].Name != "SessionCookie" {
							t.Fatal("GET advertised an off companion or an independent cache security scheme")
						}
						if !selected {
							if len(wire.Parameters) != 0 || strings.Contains(string(operation.Wire.Definition), companionName) {
								t.Fatal("off GET advertised companion cookie input")
							}
							continue
						}
						if len(wire.Parameters) != 1 || wire.Parameters[0].Name != companionName || wire.Parameters[0].In != "cookie" || wire.Parameters[0].Required || !strings.Contains(wire.Parameters[0].Description, "not an independent credential") {
							t.Fatal("selected GET omitted its exact optional non-authoritative companion input")
						}
						content := wire.Parameters[0].Content
						if len(content) != 1 || content["text/plain"].Schema.Type != "string" || content["text/plain"].Schema.MaxLength != 3800 {
							t.Fatal("selected companion cookie omitted its portable bounded text framing")
						}
						if setCookie.Required || setCookie.Schema.Type != "string" || setCookie.Schema.MaxLength != 3800 || !strings.Contains(setCookie.Description, "Secure, HttpOnly, host-only, Path=/") || !strings.Contains(setCookie.Description, "Priority=High") || !strings.Contains(setCookie.Description, "No original credential reissue") || strings.Contains(wire.Description, "No mutation, cookie emission") {
							t.Fatal("selected GET omitted bounded optional safe companion delivery or contradicted it")
						}
						continue
					}
					if wire.OperationID != "identity.session.signout" || !emitsCookie || len(wire.Parameters) != 2 || wire.Parameters[0].Name != "Origin" || wire.Parameters[1].Name != "X-CSRF-Token" || len(operation.Wire.SecuritySchemes) != 0 {
						t.Fatal("companion selection changed existing original-cookie signout security")
					}
					if strings.Contains(setCookie.Description, "browser-readable synchronizer") != synchronizer || strings.Contains(setCookie.Description, "selected encrypted companion") != selected {
						t.Fatal("signout deletion metadata diverged from independently selected cookie scopes")
					}
					if selected && (!strings.Contains(setCookie.Description, "only after the same native success") || !strings.Contains(setCookie.Description, "failure and unknown outcome preserve every selected cookie")) {
						t.Fatal("signout advertised companion deletion before confirmed native success")
					}
				}
			})
		}
	}
}

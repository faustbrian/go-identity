package passwordhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

func TestSigninRequiredPasswordChangeDeliversOnlySelectedFreshProof(t *testing.T) {
	for _, mode := range []string{"fresh", "injected-header", "disabled", "error", "replay", "cancelled", "mixed-session"} {
		t.Run(mode, func(t *testing.T) {
			f, c, owner, device := newSignin(t)
			c.RequiredPasswordChange = mode != "disabled"
			now := c.Now().UTC().Truncate(time.Second)
			signer, err := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
			if err != nil {
				t.Fatal(err)
			}
			wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "AwMDAwMDAwMDAwMDAwMDAw", Issuer: "https://issuer.test", Tenant: "tenant-a", Subject: "user-a", Audiences: []string{c.Audience}, Resource: "identity.password/user-a", Operation: "identity.password.change", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			proof, err := capability.ParseProof(wire, capability.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			owner.result.Transport = password.CookieSignin
			owner.result.State = auth.SignInStateChallengeRequired
			owner.result.Issuance.CommitOutcome = identity.CommitOutcomeCommitted
			owner.result.RequiredChange = password.RequiredPasswordChangeResult{ID: "AwMDAwMDAwMDAwMDAwMDAw", Proof: proof, ExpiresAt: now.Add(time.Minute)}
			request := signinRequest(f, device)
			switch mode {
			case "error":
				owner.err = errors.New("unavailable")
			case "replay":
				owner.result.Issuance.Replayed = true
				owner.result.RequiredChange.Proof = capability.Proof{}
			case "mixed-session":
				owner.result.Issuance.Token, _ = session.NewToken(32)
			case "cancelled":
				ctx, cancel := context.WithCancel(request.Context())
				defer cancel()
				request = request.WithContext(ctx)
				owner.cancel = cancel
			}
			var middleware []identityhttp.MiddlewareDescriptor
			if mode == "injected-header" {
				middleware = []identityhttp.MiddlewareDescriptor{{Owner: "identity/password", Middleware: identityhttp.Middleware{Name: "required-custody", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("X-Password-Change-Token", "injected")
						w.Header().Set("X-MFA-Token", "injected")
						w.Header().Set("Set-Cookie", "injected")
						next.ServeHTTP(w, r)
						w.Header().Set("X-Password-Change-Token", "unwind-injected")
					})
				}}}}
			}
			feature, err := passwordhttp.NewSigninFeatureWithMiddleware(c, middleware)
			if err != nil {
				t.Fatal(err)
			}
			h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Required password signin", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, request)
			if out.Header().Get("Set-Cookie") != "" || out.Header().Get("X-CSRF-Token") != "" || out.Header().Get("X-MFA-Token") != "" || strings.Contains(out.Body.String(), wire) || strings.Contains(out.Body.String(), "user-a") {
				t.Fatal("restricted signin disclosed session, MFA or JSON authority")
			}
			var body map[string]any
			if json.Unmarshal(out.Body.Bytes(), &body) != nil {
				t.Fatal("invalid response")
			}
			if mode == "fresh" || mode == "injected-header" {
				assertRequiredChangeWireResponse(t, doc.JSON(), "/v1/password/signin", out.Body.Bytes())
				if out.Code != http.StatusOK || out.Header().Get("X-Password-Change-Token") != wire || body["passwordChangeRequired"] != true || body["signedIn"] != false || body["challengeRequired"] == true {
					t.Fatal("selected original restricted proof was not delivered", out.Code)
				}
			} else if out.Code == http.StatusOK || out.Header().Get("X-Password-Change-Token") != "" || body["passwordChangeRequired"] == true {
				t.Fatal("non-deliverable restricted result exposed authority")
			}
		})
	}
}

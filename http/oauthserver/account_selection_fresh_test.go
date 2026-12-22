package oauthserverhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// Transport routing is not authentication. The actual three-session primary
// admission and signed auth_time are proved by native and Reference tests.
func TestAccountSelectionFreshRoutingRetainsOriginalActorAndIndependentProof(t *testing.T) {
	c, _, _ := publicSilentAuthorizationFixture(t)
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		t.Fatal(err)
	}
	actor, _ := session.NewToken(32)
	actorWire, _ := actor.Reveal()
	fresh, _ := session.NewToken(32)
	freshWire, _ := fresh.Reveal()
	csrf, _ := session.NewCSRFToken()
	csrfWire, _ := csrf.Reveal()
	for _, variant := range []string{"selected", "unselected", "missing original slot", "missing proof", "duplicate slot", "noncanonical slot", "foreign slot"} {
		t.Run(variant, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/continue", nil)
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: actorWire})
			r.Header.Set("X-Account-Set-Actor-Slot", "1")
			r.Header.Set("X-Account-Set-Reauthentication-CSRF", csrfWire)
			profile := &accountSelectionHTTPProfile{immediateFreshness: true}
			switch variant {
			case "unselected":
				profile.immediateFreshness = false
			case "missing original slot":
				r.Header.Del("Cookie")
			case "missing proof":
				r.Header.Del("X-Account-Set-Reauthentication-CSRF")
			case "duplicate slot":
				r.Header.Add("X-Account-Set-Actor-Slot", "1")
			case "noncanonical slot":
				r.Header.Set("X-Account-Set-Actor-Slot", "01")
			case "foreign slot":
				r.Header.Set("X-Account-Set-Actor-Slot", "2")
			}
			choice := new(oauth.AccountSelectionRequest)
			got, err := profile.freshChoice(decoder, r, auth.NewBearerCredential(freshWire), choice)
			if variant == "selected" {
				if err != nil || got.Token() != actorWire || choice.Reauthentication == nil || choice.Reauthentication.Session.Token() != freshWire {
					t.Fatal("transport replaced A actor with ambient B2 or lost independent proof", err)
				}
				synchronizer, err := choice.Reauthentication.CSRF.Reveal()
				if err != nil || synchronizer != csrfWire {
					t.Fatal("transport lost B2's separately borrowed synchronizer", err)
				}
			} else if err == nil || choice.Reauthentication != nil {
				t.Fatal("unsupported routing produced borrowed reauthentication authority")
			}
		})
	}
}

package sessionhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestAccountSetSlotBearerReadsOnlyExactOriginalSlot(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	decoder, err := identityhttp.NewRequestDecoder(f.config.Network.Limits)
	if err != nil {
		t.Fatal(err)
	}
	target, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := target.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/continue", nil)
	r.AddCookie(&http.Cookie{Name: "__Host-session", Value: f.wire})
	r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: f.wire})
	r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: wire})
	got, present, err := sessionhttp.ReadAccountSetSlotBearer(decoder, r, 2)
	if err != nil || !present || got.Token() != wire {
		t.Fatal("exact independent selected slot was not preserved", err)
	}
	if _, present, err := sessionhttp.ReadAccountSetSlotBearer(decoder, r, 3); err != nil || present {
		t.Fatal("ordinary or foreign slot substituted for absent chosen cookie", err)
	}
	for _, slot := range []uint8{0, 9} {
		if _, _, err := sessionhttp.ReadAccountSetSlotBearer(decoder, r, slot); err == nil {
			t.Fatal("invalid slot accepted")
		}
	}
	r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: f.wire})
	if _, _, err := sessionhttp.ReadAccountSetSlotBearer(decoder, r, 2); err == nil {
		t.Fatal("duplicate slot cookies were not rejected")
	}
}

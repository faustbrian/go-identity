package oauth_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-identity/oauth"
)

const popupSecret = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"

func popupCompleteRequest(t *testing.T) oauth.PopupCompleteRequest {
	t.Helper()
	start := signinStartRequest(t)
	ack, err := oauth.ParsePopupAcknowledgement(popupSecret)
	if err != nil {
		t.Fatal(err)
	}
	return oauth.PopupCompleteRequest{TenantID: start.TenantID, Provider: start.Provider, Channel: oauth.PopupChannel(popupSecret), Result: "c2VhbGVk", Acknowledgement: ack, FlowCookie: start.FlowCookie, Origin: start.Origin, Network: start.Network, Device: start.Device}
}

func TestPopupAcknowledgementCommitsBySHA256(t *testing.T) {
	ack, err := oauth.ParsePopupAcknowledgement(popupSecret)
	if err != nil || !ack.Valid() {
		t.Fatal("canonical acknowledgement refused", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(popupSecret)
	want := sha256.Sum256(raw)
	if ack.Commitment() != oauth.PopupCommitment(want) {
		t.Fatal("commitment is not SHA-256 of the secret")
	}
	parsed, err := oauth.ParsePopupCommitment(base64.RawURLEncoding.EncodeToString(want[:]))
	if err != nil || parsed != ack.Commitment() {
		t.Fatal("canonical commitment refused", err)
	}
	zero := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, raw := range []string{"", popupSecret[:42], popupSecret + "A", popupSecret + "=", strings.Replace(popupSecret, "A", "+", 1), popupSecret[:42] + "B", zero} {
		if _, err := oauth.ParsePopupAcknowledgement(raw); err == nil {
			t.Fatalf("noncanonical acknowledgement %q accepted", raw)
		}
		if _, err := oauth.ParsePopupCommitment(raw); err == nil {
			t.Fatalf("noncanonical commitment %q accepted", raw)
		}
	}
	if (oauth.PopupAcknowledgement{}).Valid() {
		t.Fatal("zero acknowledgement valid")
	}
}

func TestPopupAcknowledgementDestroyZeroesOnlyThatCopy(t *testing.T) {
	ack, _ := oauth.ParsePopupAcknowledgement(popupSecret)
	kept := ack
	ack.Destroy()
	if ack.Valid() || ack.Commitment() == kept.Commitment() || !kept.Valid() {
		t.Fatal("Destroy did not zero exactly its own copy")
	}
	var missing *oauth.PopupAcknowledgement
	missing.Destroy()
}

func TestPopupAcknowledgementIsRedacted(t *testing.T) {
	ack, _ := oauth.ParsePopupAcknowledgement(popupSecret)
	request := popupCompleteRequest(t)
	for _, value := range []any{ack, request} {
		if text := fmt.Sprintf("%v %+v %#v", value, value, value); strings.Contains(text, popupSecret) || !strings.Contains(text, "redacted") {
			t.Fatalf("custody formatted: %s", text)
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("custody marshalled")
		}
	}
	if _, err := ack.MarshalText(); err == nil {
		t.Fatal("acknowledgement marshalled as text")
	}
}

func TestSigninStartPopupExcludesTokenMode(t *testing.T) {
	r := signinStartRequest(t)
	ack, _ := oauth.ParsePopupAcknowledgement(popupSecret)
	r.Popup = ack.Commitment()
	if err := r.Validate(); err != nil {
		t.Fatal("popup start refused", err)
	}
	r.TokenMode = true
	if err := r.Validate(); err == nil {
		t.Fatal("popup and token mode accepted together")
	}
}

func TestPopupCompleteRequestShape(t *testing.T) {
	if err := popupCompleteRequest(t).Validate(); err != nil {
		t.Fatal("complete popup request refused", err)
	}
	for name, change := range map[string]func(*oauth.PopupCompleteRequest){
		"no provider":    func(r *oauth.PopupCompleteRequest) { r.Provider = "" },
		"short channel":  func(r *oauth.PopupCompleteRequest) { r.Channel = r.Channel[:42] },
		"padded channel": func(r *oauth.PopupCompleteRequest) { r.Channel += "=" },
		"no result":      func(r *oauth.PopupCompleteRequest) { r.Result = "" },
		"padded result":  func(r *oauth.PopupCompleteRequest) { r.Result += "=" },
		"oversized result": func(r *oauth.PopupCompleteRequest) {
			r.Result = oauth.EncryptedIdentityResult(strings.Repeat("A", oauth.MaxEncryptedIdentityResultBytes+1))
		},
		"no acknowledgement":       func(r *oauth.PopupCompleteRequest) { r.Acknowledgement = oauth.PopupAcknowledgement{} },
		"no flow cookie":           func(r *oauth.PopupCompleteRequest) { r.FlowCookie = auth.BearerCredential{} },
		"no device":                func(r *oauth.PopupCompleteRequest) { r.Device = "" },
		"origin with path":         func(r *oauth.PopupCompleteRequest) { r.Origin += "/" },
		"network with port":        func(r *oauth.PopupCompleteRequest) { r.Network += ":443" },
		"unbounded browser device": func(r *oauth.PopupCompleteRequest) { r.Device = strings.Repeat("d", 129) },
	} {
		r := popupCompleteRequest(t)
		change(&r)
		if err := r.Validate(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestPopupCallbackRequestBoundsRawQuery(t *testing.T) {
	for _, raw := range []string{"", strings.Repeat("a", 4<<10+1)} {
		if err := (oauth.PopupCallbackRequest{Raw: raw}).Validate(); err == nil {
			t.Fatalf("raw query of %d bytes accepted", len(raw))
		}
	}
}

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
)

func popupAcknowledgement(t *testing.T, fill byte) oauth.PopupAcknowledgement {
	t.Helper()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = fill
	}
	ack, err := oauth.ParsePopupAcknowledgement(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	return ack
}

func TestSigninStartPopupIntentBindsCommitment(t *testing.T) {
	p := signinOutputFixture(t)
	p.service.config.IntentKey = [32]byte{7}
	fields := func() []identity.FeatureField {
		t.Helper()
		intent, err := p.requestIntent()
		if err != nil {
			t.Fatal(err)
		}
		out, _ := intent.Fields()
		return out
	}
	redirect := fields()
	p.request.Popup = popupAcknowledgement(t, 1).Commitment()
	first := fields()
	p.request.Popup = popupAcknowledgement(t, 2).Commitment()
	second := fields()
	p.request.Popup = oauth.PopupCommitment{}
	p.request.TokenMode = true
	token := fields()
	for name, pair := range map[string][2][]identity.FeatureField{"redirect": {redirect, first}, "token": {token, first}, "commitment": {first, second}} {
		if reflect.DeepEqual(pair[0], pair[1]) {
			t.Fatalf("popup intent not distinct from %s", name)
		}
	}
}

func TestSigninStartInputOmitsPopupOutsidePopupMode(t *testing.T) {
	p := signinOutputFixture(t)
	wire, err := json.Marshal(*p.input)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), "Popup") {
		t.Fatal("redirect start input gained a popup member")
	}
	if signinStartPopup(p.request) != nil {
		t.Fatal("redirect start stored a popup commitment")
	}
	p.request.Popup = popupAcknowledgement(t, 3).Commitment()
	if got := signinStartPopup(p.request); len(got) != 32 || [32]byte(got) != [32]byte(p.request.Popup) {
		t.Fatal("popup commitment not stored")
	}
}

func TestPopupChannelIsStableAndTransactionBound(t *testing.T) {
	s := signinOutputFixture(t).service
	s.config.IntentKey = [32]byte{9}
	channel := s.popupChannel("tenant", "transaction")
	if !channel.Valid() || channel != s.popupChannel("tenant", "transaction") {
		t.Fatal("channel not canonical or not stable")
	}
	for _, other := range []oauth.PopupChannel{s.popupChannel("tenant-b", "transaction"), s.popupChannel("tenant", "transaction-b"), s.popupChannel("tenanttrans", "action")} {
		if other == channel {
			t.Fatal("channel not bound to tenant and transaction")
		}
	}
}

func TestPopupResultOpensOnlyUnderItsTenantChannelAndProvider(t *testing.T) {
	s := signinOutputFixture(t).service
	ctx := context.Background()
	channel := s.popupChannel("tenant", "transaction")
	raw := "code=c&state=s&iss=https%3A%2F%2Fissuer.example"
	sealed, err := s.sealPopupResult(ctx, "tenant", channel, "provider", raw)
	if err != nil || !sealed.Valid() {
		t.Fatal("seal", err)
	}
	if strings.Contains(string(sealed), "code") {
		t.Fatal("sealed result reveals the callback")
	}
	opened, err := s.openPopupResult(ctx, "tenant", channel, "provider", sealed)
	if err != nil || opened != raw {
		t.Fatal("open", err)
	}
	wire, _ := base64.RawURLEncoding.DecodeString(string(sealed))
	wire[len(wire)-1] ^= 1
	tampered := oauth.EncryptedIdentityResult(base64.RawURLEncoding.EncodeToString(wire))
	for name, open := range map[string]func() (string, error){
		"another tenant": func() (string, error) { return s.openPopupResult(ctx, "tenant-b", channel, "provider", sealed) },
		"another transaction's channel": func() (string, error) {
			return s.openPopupResult(ctx, "tenant", s.popupChannel("tenant", "other"), "provider", sealed)
		},
		"another tenant's channel": func() (string, error) {
			return s.openPopupResult(ctx, "tenant", s.popupChannel("tenant-b", "transaction"), "provider", sealed)
		},
		"unrelated channel": func() (string, error) {
			return s.openPopupResult(ctx, "tenant", oauth.PopupChannel(base64.RawURLEncoding.EncodeToString(make([]byte, 32))), "provider", sealed)
		},
		"another provider":    func() (string, error) { return s.openPopupResult(ctx, "tenant", channel, "provider-b", sealed) },
		"tampered ciphertext": func() (string, error) { return s.openPopupResult(ctx, "tenant", channel, "provider", tampered) },
		"not base64url":       func() (string, error) { return s.openPopupResult(ctx, "tenant", channel, "provider", "!!") },
	} {
		got, err := open()
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || got != "" {
			t.Fatalf("%s opened: %v", name, err)
		}
	}
}

func TestPopupModeChecksChannelAndAcknowledgementBeforeReservation(t *testing.T) {
	s := signinOutputFixture(t).service
	ack := popupAcknowledgement(t, 4)
	commitment := ack.Commitment()
	flow := signinCallbackFlow{}
	flow.binding.Input.Binding.TenantID, flow.binding.Input.Binding.RecordID = "tenant", "transaction"
	channel := s.popupChannel("tenant", "transaction")
	right := &signinPopupPresentation{channel: channel, ack: ack}
	forbidden := func(name string, err error) {
		t.Helper()
		var want identity.ForbiddenError
		if !errors.As(err, &want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := s.checkPopupMode(flow, nil); err != nil {
		t.Fatal("redirect transaction refused for redirect completion", err)
	}
	forbidden("redirect transaction completed by popup", s.checkPopupMode(flow, right))
	flow.binding.Input.Popup = commitment[:]
	forbidden("popup transaction completed without acknowledgement", s.checkPopupMode(flow, nil))
	if err := s.checkPopupMode(flow, right); err != nil {
		t.Fatal("matching popup presentation refused", err)
	}
	forbidden("wrong acknowledgement", s.checkPopupMode(flow, &signinPopupPresentation{channel: channel, ack: popupAcknowledgement(t, 5)}))
	forbidden("another transaction's channel", s.checkPopupMode(flow, &signinPopupPresentation{channel: s.popupChannel("tenant", "other"), ack: ack}))
	flow.erased = true
	var replayed oauth.PopupReplayedError
	if err := s.checkPopupMode(flow, right); !errors.As(err, &replayed) {
		t.Fatal("closed popup transaction not replayed", err)
	}
}

// Each frozen mode completes only through its own completion, both ways:
// popup refuses the redirect callback and signin-token, and neither redirect
// nor token transactions complete by popup. A completion is admitted when the
// stored transaction authenticates its callback variant and the popup check
// that precedes every reservation passes.
func TestSigninPopupModeIsExclusiveBothWays(t *testing.T) {
	ack := popupAcknowledgement(t, 6)
	commitment := ack.Commitment()
	for _, mode := range []string{"redirect", "token", "popup"} {
		for _, via := range []string{"callback", "token", "popup"} {
			t.Run(mode+" by "+via, func(t *testing.T) {
				var popup []byte
				if mode == "popup" {
					popup = commitment[:]
				}
				p, out, r, now := signinCallbackModesFixture(t, mode == "token", popup)
				stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
				if err != nil {
					t.Fatal(err)
				}
				if via == "token" {
					r = tokenCallbackRequest(t, r, r.Callback.Profile(), out.Binding.State)
				}
				var presentation *signinPopupPresentation
				if via == "popup" {
					b := stored.Binding.Input.Binding
					presentation = &signinPopupPresentation{channel: p.service.popupChannel(b.TenantID, b.RecordID), ack: ack}
				}
				flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, now)
				defer flow.destroy()
				if err == nil {
					err = p.service.checkPopupMode(flow, presentation)
				}
				if admitted := err == nil; admitted != (mode == map[string]string{"callback": "redirect", "token": "token", "popup": "popup"}[via]) {
					t.Fatal("cross-mode admission mismatch", err)
				}
			})
		}
	}
}

// The transport's parsed callback must carry the sealed Raw query's state:
// a Raw query for one transaction never rides on a callback parsed for
// another.
func TestPopupCallbackStateMustAgreeWithRaw(t *testing.T) {
	_, out, r, _ := signinCallbackModeFixture(t, false)
	profile := r.Callback.Profile()
	parse := func(values url.Values) oauth.Callback {
		t.Helper()
		values.Set("iss", profile.Issuer)
		callback, err := oauth.ParseQueryCallback(context.Background(), values.Encode(), profile)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(callback.Destroy)
		return callback
	}
	other := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	sealed := parse(url.Values{"code": {"sealed-code"}, "state": {out.Binding.State}})
	if !samePopupCallbackState(context.Background(), sealed, parse(url.Values{"code": {"another-code"}, "state": {out.Binding.State}})) {
		t.Fatal("callbacks with the same state disagreed")
	}
	if !samePopupCallbackState(context.Background(), sealed, parse(url.Values{"error": {"access_denied"}, "state": {out.Binding.State}})) {
		t.Fatal("a denial with the same state disagreed on state")
	}
	for name, parsed := range map[string]oauth.Callback{
		"another state":      parse(url.Values{"code": {"sealed-code"}, "state": {other}}),
		"denial for another": parse(url.Values{"error": {"access_denied"}, "state": {other}}),
		"destroyed transport": func() oauth.Callback {
			c := parse(url.Values{"code": {"sealed-code"}, "state": {out.Binding.State}})
			c.Destroy()
			return c
		}(),
	} {
		if samePopupCallbackState(context.Background(), sealed, parsed) {
			t.Fatalf("%s agreed with the sealed Raw state", name)
		}
	}
}

// PopupCallback refuses a transport callback that disagrees with the Raw
// query in variant or state, or a Raw query without state, before any read:
// this service has no pool, so reaching the transaction lookup would surface
// as UnavailableError, not ForbiddenError.
func TestPopupCallbackRefusesDisagreementBeforeAnyRead(t *testing.T) {
	p, out, r, _ := signinCallbackModeFixture(t, false)
	profile := r.Callback.Profile()
	service := &SigninCompletionService{start: p.service}
	service.start.config.MaximumDuration = time.Second
	encode := func(values url.Values) string {
		values.Set("iss", profile.Issuer)
		return values.Encode()
	}
	transport := func(raw string) oauth.SigninCallbackRequest {
		t.Helper()
		callback, err := oauth.ParseQueryCallback(context.Background(), raw, profile)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(callback.Destroy)
		request := r
		request.Callback = callback
		return request
	}
	other := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	code := encode(url.Values{"code": {"sealed-code"}, "state": {out.Binding.State}})
	denial := encode(url.Values{"error": {"access_denied"}, "state": {out.Binding.State}})
	for name, test := range map[string]struct{ raw, parsed string }{
		"raw code, transport denial":  {code, denial},
		"raw denial, transport code":  {denial, code},
		"same variant, another state": {code, encode(url.Values{"code": {"sealed-code"}, "state": {other}})},
		"same denial, another state":  {denial, encode(url.Values{"error": {"access_denied"}, "state": {other}})},
		"raw without state":           {encode(url.Values{"code": {"sealed-code"}}), code},
		"raw with an empty state":     {encode(url.Values{"code": {"sealed-code"}, "state": {""}}), code},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := service.PopupCallback(context.Background(), oauth.PopupCallbackRequest{Signin: transport(test.parsed), Raw: test.raw})
			var forbidden identity.ForbiddenError
			if !errors.As(err, &forbidden) {
				t.Fatal("disagreeing popup callback not refused before any read", err)
			}
		})
	}
	// Control: an agreeing callback passes the wiring and reaches the lookup,
	// which this pool-less service can only report as unavailable.
	_, err := service.PopupCallback(context.Background(), oauth.PopupCallbackRequest{Signin: transport(code), Raw: code})
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) {
		t.Fatal("agreeing popup callback did not reach the transaction lookup", err)
	}
	if samePopupCallbackState(context.Background(), oauth.Callback{}, transport(code).Callback) {
		t.Fatal("an empty sealed callback agreed with the transport state")
	}
}

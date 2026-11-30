package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

func TestSignupDeliveryLocalePolicyRejectsUnselectedAndUntrustedInput(t *testing.T) {
	static := SignupDeliveryConfig{Locales: []string{"en", "fi"}}
	if err := validateSignupDeliveryLocales(nil, static); err != nil {
		t.Fatal("legacy empty selection denied", err)
	}
	if err := validateSignupDeliveryLocales([]string{"fi"}, static); err == nil {
		t.Fatal("disabled policy admitted a selected locale")
	}
	selected := static
	selected.RequestLocales = true
	for _, locales := range [][]string{nil, {}, {"fi"}, {"fi", "en"}, {"en"}} {
		if err := validateSignupDeliveryLocales(locales, selected); err != nil {
			t.Fatal("supported effective locale chain denied", err)
		}
	}
	for _, locales := range [][]string{{"de"}, {"FI"}, {"fi", "fi"}, {"fi;q=0"}, {"*"}, {""}, {"fi\r\n"}, {strings.Repeat("a", 36)}, {"en", "fi", "de", "fr", "sv", "no", "da", "es", "pt"}} {
		if err := validateSignupDeliveryLocales(locales, selected); err == nil {
			t.Fatal("unsupported, noncanonical, duplicate or unbounded input admitted")
		}
	}
	for _, locales := range [][]string{nil, {"FI"}, {"fi", "fi"}, {"en_US"}, {"en;q=1"}, {"en--US"}, {strings.Repeat("a", 36)}} {
		invalid := SignupDeliveryConfig{RequestLocales: true, Locales: locales}
		if validateSignupDeliveryLocalePolicy(invalid) == nil {
			t.Fatal("noncanonical enabled startup allowlist admitted")
		}
		invalid.RequestLocales = false
		if err := validateSignupDeliveryLocalePolicy(invalid); err != nil {
			t.Fatal("new locale policy changed legacy startup validation", err)
		}
	}
}

func TestSignupDeliveryLocalesBindIntentAndPreserveLegacyFrame(t *testing.T) {
	r, _, _, _ := nativeSignupFlow(t)
	r.IdempotencyKey, _ = identity.NewIdempotencyKey(bytes.Repeat([]byte{77}, 32))
	policy := password.RegistrationPolicy{Enabled: true, RequireVerifiedEmail: true, MinimumBytes: 8, MaximumBytes: 128}
	owner := &Repository{}
	original, err := owner.signupRequestIntent(context.Background(), r, [32]byte{1}, [32]byte{2}, policy)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := original.Fields()
	remember, err := r.RememberPolicy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	// This is the shipped pre-selection frame, not today's projection. Adding
	// even an empty JSON property would remap retained legacy keyed requests.
	legacyFrame, err := json.Marshal(struct {
		Tenant, Actor, ActorKind, Action string
		Flow, Address, Origin, Callback  string
		Network, Device                  string
		Remember                         session.RememberPolicySpec
		Policy                           password.RegistrationPolicy
		Fields                           []identity.AttributeUpdate
		Username                         string `json:",omitempty"`
	}{string(r.TenantID), string(r.Caller.Request.Subject.ID), string(r.Caller.Request.Subject.Kind), string(r.Caller.Request.Action), string(r.PreAuthID), string(r.Email), r.Origin, r.CallbackURL, r.Network, r.Device, remember, policy, nil, ""})
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{1}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("golib.identity.password.signup.intent.v1\x00input\x00"))
	_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(legacyFrame))))
	_, _ = mac.Write(legacyFrame)
	matchedLegacy := false
	for _, field := range first {
		if field.Name == "input" {
			matchedLegacy = bytes.Equal(field.Value.Bytes, mac.Sum(nil))
		}
	}
	if !matchedLegacy {
		t.Fatal("unselected request changed shipped canonical intent bytes")
	}
	empty := r
	empty.DeliveryLocales = []string{}
	again, err := owner.signupRequestIntent(context.Background(), empty, [32]byte{1}, [32]byte{2}, policy)
	fields, _ := again.Fields()
	if err != nil || !reflect.DeepEqual(first, fields) {
		t.Fatal("empty selection changed the legacy request commitment", err)
	}
	var previous []identity.FeatureField
	for _, locales := range [][]string{{"fi", "en"}, {"en", "fi"}, {"fi"}} {
		selected := r
		selected.DeliveryLocales = locales
		intent, err := owner.signupRequestIntent(context.Background(), selected, [32]byte{1}, [32]byte{2}, policy)
		fields, _ := intent.Fields()
		if err != nil || reflect.DeepEqual(first, fields) || reflect.DeepEqual(previous, fields) {
			t.Fatal("different effective chain reused original signup intent", err)
		}
		previous = fields
	}
	legacy := signupPreparedInput{Schema: 1}
	wire, err := json.Marshal(legacy)
	if err != nil || bytes.Contains(wire, []byte("DeliveryLocales")) {
		t.Fatal("empty selection changed authenticated legacy input encoding", err)
	}
	base := [32]byte{3}
	old, err := signupDeliveryLocaleProfile(base, SignupDeliveryConfig{})
	if err != nil || old != base {
		t.Fatal("disabled policy changed startup profile", err)
	}
	current, err := signupDeliveryLocaleProfile(base, SignupDeliveryConfig{RequestLocales: true, Locales: []string{"en", "fi"}})
	if err != nil || current == old {
		t.Fatal("enabled delivery selection reused legacy profile", err)
	}
}

func TestSignupDeliveryLocaleValidationPrecedesCustody(t *testing.T) {
	r, _, _, _ := nativeSignupFlow(t)
	r.IdempotencyKey, _ = identity.NewIdempotencyKey(bytes.Repeat([]byte{78}, 32))
	service := &SignupService{config: func() SignupConfig {
		return SignupConfig{Delivery: SignupDeliveryConfig{RequestLocales: true, Locales: []string{"en", "fi"}}}
	}}
	for _, locales := range [][]string{{"de"}, {"FI"}, {"en", "en"}, {"fi;q=0"}} {
		bad := r
		bad.DeliveryLocales = locales
		// This minimal service deliberately has no repository, key, password
		// preparer or coordinator: denial must occur before touching any of them.
		if _, err := service.Signup(context.Background(), bad); err != password.ErrPasswordWork {
			t.Fatal("invalid selection reached password or request custody", err)
		}
	}
	if r.Password.Len() == 0 {
		t.Fatal("locale validation destroyed caller password")
	}
}

func TestSignupDeliveryLocaleGenerationIsInvocationLocal(t *testing.T) {
	configured := []string{"en", "fi"}
	service := &SignupService{config: func() SignupConfig {
		return SignupConfig{Delivery: SignupDeliveryConfig{RequestLocales: true, Locales: configured}}
	}}
	r := password.SignupRequest{DeliveryLocales: []string{"fi"}}
	selected := service.generationForSignup(r.DeliveryLocales)
	if !slices.Equal(selected.delivery.locales, []string{"fi"}) {
		t.Fatal("generation did not use selected effective chain")
	}
	r.DeliveryLocales[0] = "en"
	selected.delivery.locales[0] = "fi-FI"
	if !slices.Equal(configured, []string{"en", "fi"}) || !slices.Equal(service.generationForSignup(nil).delivery.locales, configured) {
		t.Fatal("one request mutated static delivery or another request")
	}
}

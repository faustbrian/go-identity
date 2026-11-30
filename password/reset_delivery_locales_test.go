package password_test

import (
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
)

func TestResetRequestDeliveryLocalesAreBoundedTransportInput(t *testing.T) {
	base := signupInput(t)
	base.Caller.Request.Action = "identity.password.reset-request"
	id, _ := identity.NewCommandID()
	r := password.ResetRequestRequest{TenantID: base.TenantID, CommandID: id, Identifier: "person@example.test", CallbackURL: "https://identity.test/reset", IdempotencyKey: base.IdempotencyKey, Caller: base.Caller, Origin: base.Origin, Network: base.Network, Device: base.Device}
	for _, locales := range [][]string{nil, {}, {"fi", "en"}, {"zh-Hant-TW"}} {
		r.DeliveryLocales = locales
		if err := r.Validate(); err != nil {
			t.Fatal("bounded pre-negotiated locale chain denied", err)
		}
	}
	for _, locales := range [][]string{{""}, {"fi", "fi"}, {"fi;q=1"}, {"*"}, {"fi\r\n"}, {"ä"}, {strings.Repeat("a", 36)}, {"en", "fi", "sv", "da", "de", "fr", "es", "it", "pt"}} {
		r.DeliveryLocales = locales
		if r.Validate() == nil {
			t.Fatal("malformed or unbounded locale chain admitted")
		}
	}
}

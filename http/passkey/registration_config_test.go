package passkeyhttp

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// Registration construction refuses every incomplete or unsafe configuration
// before any request is served, for both the options and verify variants.
func TestRegistrationHandlersRefuseEveryInvalidConfiguration(t *testing.T) {
	base, _, _, _, _, _ := registrationFixture(t)
	for _, complete := range []bool{false, true} {
		if _, err := newRegistrationHandler(base, nil, complete); err != nil {
			t.Fatal("the fixture configuration was refused", complete, err)
		}
	}
	zeroKey := session.CSRFKey{}
	// Seventeen distinct nonzero versions fail only the count clause.
	seventeenKeys := make([]session.CSRFKey, 0, 17)
	for version := uint32(1); version <= 17; version++ {
		key, err := session.NewCSRFKey(version, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		seventeenKeys = append(seventeenKeys, key)
	}
	sixteen := base
	sixteen.CSRFKeys = seventeenKeys[:16]
	if _, err := newRegistrationHandler(sixteen, nil, false); err != nil {
		t.Fatal("sixteen distinct keys were refused", err)
	}
	duplicate := base.CSRFKeys[0]
	deviceCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]func(*RegistrationConfig){
		"no sessions":              func(c *RegistrationConfig) { c.Sessions = nil },
		"no service":               func(c *RegistrationConfig) { c.Service = nil },
		"no proofs":                func(c *RegistrationConfig) { c.Proofs = nil },
		"no policy revision":       func(c *RegistrationConfig) { c.PolicyRevision = 0 },
		"no clock":                 func(c *RegistrationConfig) { c.Now = nil },
		"duration too short":       func(c *RegistrationConfig) { c.MaximumDuration = time.Millisecond - 1 },
		"duration too long":        func(c *RegistrationConfig) { c.MaximumDuration = 30*time.Second + 1 },
		"no audience":              func(c *RegistrationConfig) { c.Audience = "" },
		"audience too long":        func(c *RegistrationConfig) { c.Audience = strings.Repeat("a", 257) },
		"audience with space":      func(c *RegistrationConfig) { c.Audience = "ident ity" },
		"no csrf keys":             func(c *RegistrationConfig) { c.CSRFKeys = nil },
		"too many csrf keys":       func(c *RegistrationConfig) { c.CSRFKeys = seventeenKeys },
		"zero csrf key version":    func(c *RegistrationConfig) { c.CSRFKeys = append(c.CSRFKeys, zeroKey) },
		"duplicate csrf key":       func(c *RegistrationConfig) { c.CSRFKeys = append(c.CSRFKeys, duplicate) },
		"invalid network":          func(c *RegistrationConfig) { c.Network = identityhttp.NetworkConfig{} },
		"invalid origin":           func(c *RegistrationConfig) { c.Origin = "" },
		"invalid session cookie":   func(c *RegistrationConfig) { c.SessionCookie = session.CookiePolicy{} },
		"device cookie as session": func(c *RegistrationConfig) { c.SessionCookie = deviceCookie },
		"invalid device codec":     func(c *RegistrationConfig) { c.Device = session.BrowserDeviceConfig{} },
	}
	for name, mutate := range rows {
		for _, complete := range []bool{false, true} {
			c := base
			c.CSRFKeys = append([]session.CSRFKey(nil), base.CSRFKeys...)
			mutate(&c)
			if h, err := newRegistrationHandler(c, nil, complete); h != nil || err == nil {
				t.Fatal("an invalid registration configuration was accepted", name, complete)
			}
		}
	}
	// Each variant requires its own rate owner and not the other's.
	options := base
	options.OptionsRate = nil
	if _, err := newRegistrationHandler(options, nil, false); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("options accepted a missing options rate", err)
	}
	if _, err := newRegistrationHandler(options, nil, true); err != nil {
		t.Fatal("verify required the options rate", err)
	}
	verify := base
	verify.VerificationRate = nil
	if _, err := newRegistrationHandler(verify, nil, true); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("verify accepted a missing verification rate", err)
	}
	if _, err := newRegistrationHandler(verify, nil, false); err != nil {
		t.Fatal("options required the verification rate", err)
	}
}

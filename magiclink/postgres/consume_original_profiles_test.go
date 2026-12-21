package magiclinkpostgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// This tests immutable configuration selection only. Signed origin, original
// browser possession and current query authorization remain native obligations.
func originalProfileFixture() (*ConsumeService, *RequestService) {
	pool := &database.Pool{}
	c := RequestConfig{GlobalAuthorityID: "deployment", PolicyID: "login", IssuerURL: "https://issuer.test",
		Session: sessionpg.Config{Schema: "sessions", MaximumDuration: time.Second}}
	c.Issuer.Audience = "identity"
	current := &RequestService{pool: pool, configuration: [32]byte{1}, config: func() RequestConfig { return c }}
	old := c
	old.Signup = &SignupConfig{SchemaID: "signup", SchemaVersion: 1, Domain: kernel.MagicLinkRegistrationDomainConfig{}}
	original := &RequestService{pool: pool, configuration: [32]byte{2}, config: func() RequestConfig { return old }}
	return &ConsumeService{request: current}, original
}

func TestOriginalRequestProfilesAreBoundedExactMetadataSelection(t *testing.T) {
	current, original := originalProfileFixture()
	selected, err := current.WithOriginalRequestProfiles(original)
	if err != nil {
		t.Fatal(err)
	}
	profiles := []struct {
		encoded string
		want    *RequestService
	}{
		{"0100000000000000000000000000000000000000000000000000000000000000", current.request},
		{"0200000000000000000000000000000000000000000000000000000000000000", original},
	}
	for _, profile := range profiles {
		got, err := selected.originalRequestForPayload(capability.Payload{Caveats: map[string]string{"magiclink.profile": profile.encoded}})
		if err != nil || got != profile.want {
			t.Fatal("retained metadata owner was not selected exactly", err)
		}
	}
	for _, encoded := range []string{"", "02", "0300000000000000000000000000000000000000000000000000000000000000", "020000000000000000000000000000000000000000000000000000000000000A"} {
		got, err := selected.originalRequestForPayload(capability.Payload{Caveats: map[string]string{"magiclink.profile": encoded}})
		if err == nil || got != nil {
			t.Fatal("unknown original profile used a fallback")
		}
	}
	if current.originalRequests != nil {
		t.Fatal("selecting original profiles mutated the current service")
	}
	if _, err := selected.WithOriginalRequestProfiles(original); err == nil {
		t.Fatal("retained configuration was silently accumulated")
	}
}

func TestOriginalRequestProfilesRejectForeignOwners(t *testing.T) {
	for name, change := range map[string]func(*RequestService){
		"primary":         func(s *RequestService) { s.pool = &database.Pool{} },
		"current profile": func(s *RequestService) { s.configuration = [32]byte{1} },
		"zero profile":    func(s *RequestService) { s.configuration = [32]byte{} },
		"issuer": func(s *RequestService) {
			c := s.config()
			c.IssuerURL = "https://foreign.test"
			s.config = func() RequestConfig { return c }
		},
		"audience": func(s *RequestService) {
			c := s.config()
			c.Issuer.Audience = "foreign"
			s.config = func() RequestConfig { return c }
		},
		"session": func(s *RequestService) {
			c := s.config()
			c.Session.Schema = "foreign"
			s.config = func() RequestConfig { return c }
		},
		"deployment": func(s *RequestService) {
			c := s.config()
			c.GlobalAuthorityID = "foreign"
			s.config = func() RequestConfig { return c }
		},
		"policy": func(s *RequestService) {
			c := s.config()
			c.PolicyID = "foreign"
			s.config = func() RequestConfig { return c }
		},
	} {
		t.Run(name, func(t *testing.T) {
			current, original := originalProfileFixture()
			change(original)
			if out, err := current.WithOriginalRequestProfiles(original); err == nil || out != nil {
				t.Fatal("foreign original configuration was admitted")
			}
		})
	}
	current, original := originalProfileFixture()
	for _, profiles := range [][]*RequestService{nil, {nil}, {original, original}, make([]*RequestService, 17)} {
		if out, err := current.WithOriginalRequestProfiles(profiles...); err == nil || out != nil {
			t.Fatal("empty, duplicate, nil or unbounded original profiles admitted")
		}
	}
}

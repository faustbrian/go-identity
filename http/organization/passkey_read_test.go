package organizationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

var _ organizationhttp.PasskeyReadService = (*organization.PasskeyReader)(nil)

type passkeyReadPort struct{ f *cookieReadFixture }

func (p passkeyReadPort) Get(ctx context.Context, r organization.PasskeyReadRequest) (organization.View, error) {
	if r.CorrelationID != string(organization.Get) {
		return organization.View{}, organization.ErrInvalidInput
	}
	return p.f.read(ctx, string(r.TenantID), r.Credential, r.OrganizationID, string(r.Cursor), r.Limit)
}
func (p passkeyReadPort) ListMembers(ctx context.Context, r organization.PasskeyReadRequest) (organization.View, error) {
	if r.CorrelationID != string(organization.ListMembers) {
		return organization.View{}, organization.ErrInvalidInput
	}
	return p.f.read(ctx, string(r.TenantID), r.Credential, r.OrganizationID, string(r.Cursor), r.Limit)
}

func TestPasskeyReadValidatesSelectedDependenciesAndRedactsConfig(t *testing.T) {
	f := newCookieReadFixture(t, "passkey")
	base := f.config
	config := organizationhttp.PasskeyReadConfig{Network: base.Network, Sessions: base.Sessions, Reader: passkeyReadPort{f}, SafeRate: base.SafeRate, Cookie: base.Cookie, Now: base.Now, MaximumDuration: base.MaximumDuration}
	for name, change := range map[string]func(*organizationhttp.PasskeyReadConfig){
		"reader":           func(c *organizationhttp.PasskeyReadConfig) { c.Reader = nil },
		"typed nil reader": func(c *organizationhttp.PasskeyReadConfig) { c.Reader = (*organization.PasskeyReader)(nil) },
		"sessions":         func(c *organizationhttp.PasskeyReadConfig) { c.Sessions = nil },
		"rate":             func(c *organizationhttp.PasskeyReadConfig) { c.SafeRate = nil },
		"cookie":           func(c *organizationhttp.PasskeyReadConfig) { c.Cookie = session.CookiePolicy{} },
		"clock":            func(c *organizationhttp.PasskeyReadConfig) { c.Now = nil },
		"duration":         func(c *organizationhttp.PasskeyReadConfig) { c.MaximumDuration = 0 },
		"long duration":    func(c *organizationhttp.PasskeyReadConfig) { c.MaximumDuration = 31 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			c := config
			change(&c)
			_, err := organizationhttp.NewPasskeyReadFeature(organizationhttp.PasskeyReadFeatureConfig{Config: c, Get: true})
			if !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid selected dependency accepted", err)
			}
		})
	}
	if _, err := organizationhttp.NewPasskeyReadFeature(organizationhttp.PasskeyReadFeatureConfig{Config: config}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("empty selection accepted", err)
	}
	if _, err := organizationhttp.NewPasskeyReadFeature(organizationhttp.PasskeyReadFeatureConfig{Config: config, MemberList: true}); err != nil {
		t.Fatal("member-only selection failed", err)
	}
	if _, err := json.Marshal(config); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("config exported borrowed owners", err)
	}
	if !strings.Contains(fmt.Sprintf("%#v", config), "redacted") || strings.Contains(fmt.Sprintf("%#v", config), "__Host-organization_session") {
		t.Fatal("config formatting exposed private policy")
	}
	if _, err := config.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("config text exported borrowed owners", err)
	}
	if !strings.Contains(config.LogValue().String(), "redacted") {
		t.Fatal("config logging not redacted")
	}
}

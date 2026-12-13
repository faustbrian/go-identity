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

var _ organizationhttp.OAuthReadService = (*organization.OAuthReader)(nil)

type oauthReadPort struct{ f *cookieReadFixture }

func (p oauthReadPort) Get(ctx context.Context, r organization.OAuthReadRequest) (organization.View, error) {
	if r.CorrelationID != string(organization.Get) {
		return organization.View{}, organization.ErrInvalidInput
	}
	return p.f.read(ctx, string(r.TenantID), r.Credential, r.OrganizationID, string(r.Cursor), r.Limit)
}
func (p oauthReadPort) ListMembers(ctx context.Context, r organization.OAuthReadRequest) (organization.View, error) {
	if r.CorrelationID != string(organization.ListMembers) {
		return organization.View{}, organization.ErrInvalidInput
	}
	return p.f.read(ctx, string(r.TenantID), r.Credential, r.OrganizationID, string(r.Cursor), r.Limit)
}

func TestOAuthReadValidatesSelectedDependenciesAndRedactsConfig(t *testing.T) {
	f := newCookieReadFixture(t, "oauth")
	base := f.config
	config := organizationhttp.OAuthReadConfig{Network: base.Network, Sessions: base.Sessions, Reader: oauthReadPort{f}, SafeRate: base.SafeRate, Cookie: base.Cookie, Now: base.Now, MaximumDuration: base.MaximumDuration}
	for name, change := range map[string]func(*organizationhttp.OAuthReadConfig){
		"reader":           func(c *organizationhttp.OAuthReadConfig) { c.Reader = nil },
		"typed nil reader": func(c *organizationhttp.OAuthReadConfig) { c.Reader = (*organization.OAuthReader)(nil) },
		"sessions":         func(c *organizationhttp.OAuthReadConfig) { c.Sessions = nil },
		"rate":             func(c *organizationhttp.OAuthReadConfig) { c.SafeRate = nil },
		"cookie":           func(c *organizationhttp.OAuthReadConfig) { c.Cookie = session.CookiePolicy{} },
		"clock":            func(c *organizationhttp.OAuthReadConfig) { c.Now = nil },
		"duration":         func(c *organizationhttp.OAuthReadConfig) { c.MaximumDuration = 0 },
		"long duration":    func(c *organizationhttp.OAuthReadConfig) { c.MaximumDuration = 31 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			c := config
			change(&c)
			_, err := organizationhttp.NewOAuthReadFeature(organizationhttp.OAuthReadFeatureConfig{Config: c, Get: true})
			if !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid selected dependency accepted", err)
			}
		})
	}
	if _, err := organizationhttp.NewOAuthReadFeature(organizationhttp.OAuthReadFeatureConfig{Config: config}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("empty selection accepted", err)
	}
	if _, err := organizationhttp.NewOAuthReadFeature(organizationhttp.OAuthReadFeatureConfig{Config: config, MemberList: true}); err != nil {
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

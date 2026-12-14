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

var _ organizationhttp.OAuthSelfListService = (*organization.OAuthReader)(nil)

type oauthSelfListPort struct{ *cookieSelfListPort }

func (p *oauthSelfListPort) ListOrganizations(ctx context.Context, r organization.OAuthListOrganizationsRequest) (organization.ListOrganizationsResult, error) {
	return p.list(ctx, r.TenantID, r.Credential, r.Cursor, r.Limit, r.CorrelationID)
}

func oauthSelfListConfig(f *cookieReadFixture, p *cookieSelfListPort, reads bool) organizationhttp.OAuthSelfListFeatureConfig {
	c := f.config
	config := organizationhttp.OAuthReadConfig{Network: c.Network, Sessions: c.Sessions, SafeRate: c.SafeRate, Cookie: c.Cookie, Now: c.Now, MaximumDuration: c.MaximumDuration}
	if reads {
		config.Reader = oauthReadPort{f}
	}
	return organizationhttp.OAuthSelfListFeatureConfig{Config: config, Lister: &oauthSelfListPort{p}, Get: reads, MemberList: reads}
}

func TestOAuthSelfListSelectedDependenciesAndRedaction(t *testing.T) {
	f := newCookieReadFixture(t, "oauth")
	for _, mode := range []string{"lister", "typed lister", "reader", "typed reader", "sessions", "rate", "cookie", "clock", "duration"} {
		t.Run(mode, func(t *testing.T) {
			c := oauthSelfListConfig(f, newCookieSelfListPort(), false)
			switch mode {
			case "lister":
				c.Lister = nil
			case "typed lister":
				c.Lister = (*organization.OAuthReader)(nil)
			case "reader":
				c.Get = true
			case "typed reader":
				c.MemberList = true
				c.Config.Reader = (*organization.OAuthReader)(nil)
			case "sessions":
				c.Config.Sessions = nil
			case "rate":
				c.Config.SafeRate = nil
			case "cookie":
				c.Config.Cookie = session.CookiePolicy{}
			case "clock":
				c.Config.Now = nil
			case "duration":
				c.Config.MaximumDuration = 31 * time.Second
			}
			if _, err := organizationhttp.NewOAuthSelfListFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid selected dependency accepted", err)
			}
		})
	}
	c := oauthSelfListConfig(f, newCookieSelfListPort(), false)
	if _, err := json.Marshal(c); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("config serialized borrowed owners", err)
	}
	if _, err := c.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("config text serialized borrowed owners", err)
	}
	if !strings.Contains(fmt.Sprintf("%#v", c), "redacted") || !strings.Contains(c.LogValue().String(), "redacted") {
		t.Fatal("config formatting exposed owners")
	}
}

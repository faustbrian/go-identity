package reference

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

type registrationCacheConsumerResolver struct {
	calls    int
	metadata sso.OIDCStaticMetadata
}

func (r *registrationCacheConsumerResolver) ResolveOIDCRegistrationMetadata(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error) {
	r.calls++
	return r.metadata, nil
}

func TestSSOProviderRegisterOIDCDiscoveryCacheConsumer(t *testing.T) {
	const issuer = "https://idp.example.test/issuer"
	source := url.URL{Scheme: "https", Host: "idp.example.test", Path: "/.well-known/openid-configuration"}
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{
		Issuer: issuer, AuthorizationEndpoint: "https://idp.example.test/authorize",
		TokenEndpoint: "https://idp.example.test/token", JWKSURI: "https://idp.example.test/jwks",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, cached := range []bool{false, true} {
		t.Run(map[bool]string{false: "unselected default", true: "opt-in shared configuration"}[cached], func(t *testing.T) {
			upstream := &registrationCacheConsumerResolver{metadata: metadata}
			selection := SSOProviderRegisterOIDCDiscoveryConfiguration{Issuer: issuer, DiscoveryURL: source, Resolver: upstream}
			if cached {
				selection.Cache = &SSOProviderRegisterOIDCDiscoveryCacheConfiguration{}
			}
			resolver, err := selection.registrationResolver()
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				got, err := resolver.ResolveOIDCRegistrationMetadata(t.Context(), issuer, source)
				if err != nil || got != metadata {
					t.Fatal("selected native resolver lost the approved static configuration", err)
				}
			}
			wantCalls := 2
			if cached {
				wantCalls = 1
			}
			if upstream.calls != wantCalls {
				t.Fatal("cache selection changed the default or failed to reuse configuration", upstream.calls)
			}
			if cached {
				foreign := source
				foreign.Path += "/other"
				got, err := resolver.ResolveOIDCRegistrationMetadata(t.Context(), issuer, foreign)
				if !errors.Is(err, sso.ErrForbidden) || got != (sso.OIDCStaticMetadata{}) || upstream.calls != 1 {
					t.Fatal("warm configuration cache accepted another source", err)
				}
			}
		})
	}
}

func TestSSOProviderRegisterOIDCDiscoveryCacheRejectsInvalidSelection(t *testing.T) {
	for _, ttl := range []time.Duration{-time.Second, time.Minute, 24*time.Hour + time.Second} {
		c := staticOIDCRegistrationSelection()
		c.SSOProviderRegisterOIDC.Discovery = &SSOProviderRegisterOIDCDiscoveryConfiguration{
			Issuer: "https://idp.example.test/issuer", DiscoveryURL: url.URL{Scheme: "https", Host: "idp.example.test", Path: "/metadata"},
			Cache: &SSOProviderRegisterOIDCDiscoveryCacheConfiguration{TTL: ttl},
		}
		if err := validateSSOProviderRegisterOIDCSelection(c); err == nil {
			t.Fatal("invalid opt-in cache was accepted by Reference selection", ttl)
		}
	}
}

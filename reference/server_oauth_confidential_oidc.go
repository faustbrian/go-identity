package reference

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauthserver"
	oauth "github.com/faustbrian/go-oauth-server"
)

func (s *Server) oauthConfidentialOIDCFeatures(network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	//glippy:ignore context/no-background -- NewServer has no caller context; this one construction root bounds every feature constructor below, which perform no IO.
	ctx := context.Background()
	n := s.state.features.oauthConfidentialOIDC
	if n == nil || n.transport == nil {
		return nil, nil
	}
	issuer, err := url.Parse(n.issuer.String())
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	host := issuer.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	var tenantMatched bool
	for _, binding := range network.TenantHosts {
		if binding.Host == host && binding.TenantID == n.tenant {
			tenantMatched = true
			break
		}
	}
	if !tenantMatched {
		return nil, identityhttp.ErrInvalidInput
	}
	shared := s.state.httpRate.backend
	rate := oauthhttp.RateConfig{Shared: shared, Namespace: n.transport.Namespace, Now: time.Now, MaximumDuration: n.rateBudget}
	browserFeature := oauthhttp.NewFeatureWithHumanAuthorization
	if n.prelogin != nil {
		browserFeature = func(ctx context.Context, c oauthhttp.FeatureConfig, auth oauthhttp.HumanAuthorizationConfig) (identityhttp.Feature, error) {
			return oauthhttp.NewFeatureWithPublicAuthorizationPrelogin(ctx, c, auth, oauthhttp.AuthorizationPreloginConfig{
				Service: n.prelogin.service, AuthRate: s.state.httpRate.limiter,
			})
		}
	} else if n.humanExchange {
		browserFeature = oauthhttp.NewFeatureWithHumanAuthorizationAndExchange
	} else if !n.public && n.accountSelection != nil {
		browserFeature = func(ctx context.Context, c oauthhttp.FeatureConfig, auth oauthhttp.HumanAuthorizationConfig) (identityhttp.Feature, error) {
			return oauthhttp.NewFeatureWithPairwiseAccountSelection(ctx, c, auth, *n.accountSelection)
		}
	} else if n.public {
		browserFeature = func(ctx context.Context, c oauthhttp.FeatureConfig, auth oauthhttp.HumanAuthorizationConfig) (identityhttp.Feature, error) {
			return oauthhttp.NewFeatureWithPublicAuthorization(ctx, c, auth, oauthhttp.PublicAuthorizationOptions{
				FreshAuthentication: n.fresh, Silent: n.silent,
				AccountSelection: n.accountSelection,
			})
		}
	}
	browser, err := browserFeature(ctx, oauthhttp.FeatureConfig{
		Service: n.core, Token: true, Revoke: true, Introspect: n.humanExchange, Network: network, Rate: rate, Now: time.Now, MaximumDuration: n.maximum,
	}, oauthhttp.HumanAuthorizationConfig{SessionCookie: n.cookie})
	if err != nil {
		return nil, err
	}
	safe := n.publicRate
	if !n.public {
		safe, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
			Shared: shared, Namespace: n.transport.Namespace, Now: time.Now, MaximumDuration: n.rateBudget,
			Degraded: n.transport.Degraded, EmergencyMaximumKeys: n.transport.EmergencyMaximumKeys,
		})
		if err != nil {
			return nil, err
		}
	}
	if n.discovery {
		browser, err = oauthhttp.NewFeatureWithOAuthDiscovery(ctx, browser, oauthhttp.OAuthDiscoveryConfig{
			Service: n.core, Network: network, SafeRate: safe, MaximumDuration: n.maximum,
		})
		if err != nil {
			if !n.public {
				_ = safe.Close()
			}
			return nil, err
		}
	}
	if n.resourceVerifier != nil {
		op, challenger, err := oauthhttp.NewProtectedResourceMetadataOperationWithChallenges(ctx, oauthhttp.ProtectedResourceMetadataConfig{
			Verifier: n.resourceVerifier, Network: network, SafeRate: safe, MaximumDuration: n.maximum,
		})
		if err == nil && !referenceResourceNamesAuthorizationServer(ctx, n.core, n.resourceVerifier) {
			err = identityhttp.ErrInvalidInput
		}
		if err == nil {
			browser, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: browser.ID(), Operations: append(browser.Operations(), op)})
		}
		if err != nil {
			if !n.public {
				_ = safe.Close()
			}
			return nil, err
		}
		s.resourceChallenger = challenger
	}
	if registration := n.registration; registration != nil {
		op, err := oauthhttp.NewDynamicRegistrationOperation(oauthhttp.DynamicRegistrationConfig{
			Enabled: true, Native: n.core, Owner: registration.owner,
			Origin: identityhttp.Origin(n.issuer.String()), Network: network, Rate: rate, MaximumDuration: n.maximum,
		})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
		browser, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: browser.ID(), Operations: append(browser.Operations(), op)})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
	}
	if n.publicClientRead != nil {
		ops, err := oauthhttp.NewClientPublicReadOperations(oauthhttp.ClientPublicReadConfig{
			Native: n.core, Sessions: n.publicClientRead, SessionCookie: n.cookie,
			Network: network, Origin: identityhttp.Origin(n.issuer.String()), TenantID: n.tenant,
			SafeRate: safe, Now: time.Now, MaximumDuration: n.maximum,
		})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
		browser, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: browser.ID(), Operations: append(browser.Operations(), ops...)})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
	}
	if n.clientReads != nil {
		ops, err := oauthhttp.NewClientReadOperations(oauthhttp.ClientReadConfig{
			Native: n.core, Owner: n.clientReads.owner, Sessions: n.clientReads.sessions, SessionCookie: n.cookie,
			Network: network, Origin: identityhttp.Origin(n.issuer.String()), TenantID: n.tenant,
			SafeRate: safe, Now: time.Now, MaximumDuration: n.maximum,
		})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
		browser, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: browser.ID(), Operations: append(browser.Operations(), ops...)})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
	}
	if selected := n.clientMutations; selected != nil {
		ops := browser.Operations()
		if selected.create {
			op, err := oauthhttp.NewClientCreateOperation(oauthhttp.ClientCreateConfig{
				Native: n.core, Owner: selected.owner, Sessions: selected.sessions, SessionCookie: n.cookie,
				Network: network, Origin: identityhttp.Origin(n.issuer.String()), TenantID: n.tenant,
				AdminRate: selected.admin, Now: time.Now, MaximumDuration: n.maximum,
			})
			if err != nil {
				_ = safe.Close()
				return nil, err
			}
			ops = append(ops, op)
		}
		if selected.update {
			op, err := oauthhttp.NewClientUpdateOperation(oauthhttp.ClientUpdateConfig{
				Native: n.core, Owner: selected.owner, Sessions: selected.sessions, SessionCookie: n.cookie,
				Network: network, Origin: identityhttp.Origin(n.issuer.String()), TenantID: n.tenant,
				AdminRate: selected.admin, Now: time.Now, MaximumDuration: n.maximum,
			})
			if err != nil {
				_ = safe.Close()
				return nil, err
			}
			ops = append(ops, op)
		}
		if selected.delete {
			op, err := oauthhttp.NewClientDeleteOperation(oauthhttp.ClientDeleteConfig{
				Native: n.core, Owner: selected.owner, Sessions: selected.sessions, SessionCookie: n.cookie,
				Network: network, Origin: identityhttp.Origin(n.issuer.String()), TenantID: n.tenant,
				AdminRate: selected.admin, Now: time.Now, MaximumDuration: n.maximum,
			})
			if err != nil {
				_ = safe.Close()
				return nil, err
			}
			ops = append(ops, op)
		}
		browser, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: browser.ID(), Operations: ops})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
	}
	if selected := n.clientRotation; selected != nil {
		op, err := oauthhttp.NewClientRotateSecretOperation(oauthhttp.ClientRotateSecretConfig{
			Native: n.core, Owner: selected.owner, Sessions: selected.sessions, SessionCookie: n.cookie,
			Network: network, Origin: identityhttp.Origin(n.issuer.String()), TenantID: n.tenant,
			Rate: n.consentRate, Now: time.Now, MaximumDuration: n.maximum,
		})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
		browser, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: browser.ID(), Operations: append(browser.Operations(), op)})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
	}
	if n.consentReads != nil {
		ops, err := oauthhttp.NewConsentReadOperations(oauthhttp.ConsentReadConfig{
			Native: n.core, Sessions: n.consentReads, SessionCookie: n.cookie,
			Network: network, Origin: identityhttp.Origin(n.issuer.String()), TenantID: n.tenant,
			SafeRate: safe, Now: time.Now, MaximumDuration: n.maximum,
		})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
		if n.consentDelete {
			withdrawal, err := oauthhttp.NewConsentDeleteOperation(oauthhttp.ConsentDeleteConfig{
				Native: n.core, Sessions: n.consentReads, SessionCookie: n.cookie,
				Network: network, Origin: identityhttp.Origin(n.issuer.String()), TenantID: n.tenant,
				Rate: n.consentRate, Now: time.Now, MaximumDuration: n.maximum,
			})
			if err != nil {
				_ = safe.Close()
				return nil, err
			}
			ops = append(ops, withdrawal)
		}
		if n.consentUpdate {
			narrowing, err := oauthhttp.NewConsentUpdateOperation(oauthhttp.ConsentUpdateConfig{
				Native: n.core, Sessions: n.consentReads, SessionCookie: n.cookie,
				Network: network, Origin: identityhttp.Origin(n.issuer.String()), TenantID: n.tenant,
				Rate: n.consentRate, Now: time.Now, MaximumDuration: n.maximum,
			})
			if err != nil {
				_ = safe.Close()
				return nil, err
			}
			ops = append(ops, narrowing)
		}
		browser, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: browser.ID(), Operations: append(browser.Operations(), ops...)})
		if err != nil {
			_ = safe.Close()
			return nil, err
		}
	}
	readConfig := oauthhttp.OIDCReadFeatureConfig{
		Service: n.provider, ProtocolFeatures: []identityhttp.Feature{browser}, Network: network,
		SafeRate: safe, Rate: rate, MaximumDuration: n.maximum,
	}
	var read identityhttp.Feature
	if n.logout != nil {
		readWithLogout := oauthhttp.NewOIDCReadFeatureWithLogout
		if n.public {
			readWithLogout = oauthhttp.NewPublicOIDCReadFeatureWithLogout
		}
		read, err = readWithLogout(ctx, readConfig, oauthhttp.OIDCLogoutConfig{
			SessionCookie: n.cookie, CSRFCookie: n.logout.config.CSRFCookie, Continuation: n.logout.envelope,
			ContinuationKeyReference: n.logout.config.ContinuationKeyReference, Now: time.Now,
		})
	} else if n.humanExchange {
		read, err = oauthhttp.NewHumanExchangeOIDCReadFeature(ctx, readConfig)
	} else if n.public && n.claims == confidentialOIDCEmail {
		read, err = oauthhttp.NewPublicEmailOIDCReadFeature(ctx, readConfig)
	} else if n.public && n.claims == confidentialOIDCName {
		read, err = oauthhttp.NewPublicProfileOIDCReadFeature(ctx, readConfig)
	} else if n.public && n.pairwise != nil {
		read, err = oauthhttp.NewPublicPairwiseOIDCReadFeature(ctx, readConfig)
	} else if n.public {
		read, err = oauthhttp.NewPublicOIDCReadFeature(ctx, readConfig)
	} else if n.pairwise != nil {
		read, err = oauthhttp.NewPairwiseOIDCReadFeature(ctx, readConfig)
	} else if n.claims == confidentialOIDCEmail {
		read, err = oauthhttp.NewEmailOIDCReadFeature(ctx, readConfig)
	} else if n.claims == confidentialOIDCName {
		read, err = oauthhttp.NewProfileOIDCReadFeature(ctx, readConfig)
	} else if n.claims == confidentialOIDCPhone {
		read, err = oauthhttp.NewPhoneOIDCReadFeature(ctx, readConfig)
	} else {
		read, err = oauthhttp.NewOIDCReadFeature(ctx, readConfig)
	}
	if err != nil {
		if !n.public {
			_ = safe.Close()
		}
		return nil, err
	}
	selected := []identityhttp.Feature{browser, read}
	for i, feature := range selected {
		ops := feature.Operations()
		for j := range ops {
			ops[j].Handler = &passkeyLifetimeHandler{state: s.state, next: ops[j].Handler}
		}
		var requires []identityhttp.ModuleID
		if feature.ID() == read.ID() {
			// The browser feature is the only sibling passed to the read constructor.
			requires = []identityhttp.ModuleID{browser.ID()}
		}
		selected[i], err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Requires: requires, Operations: ops})
		if err != nil {
			return nil, err
		}
	}
	return selected, nil
}

// referenceResourceNamesAuthorizationServer requires the two well-known
// documents to point at each other: the authorization server lists this
// resource in protected_resources and the resource lists that issuer in
// authorization_servers. Both come from the native constructors' own
// projections, never from request input.
func referenceResourceNamesAuthorizationServer(ctx context.Context, core *oauth.Service, verifier *oauth.ResourceVerifier) bool {
	authorization, err := core.DiscoveryOauth(ctx, oauth.DiscoveryOauthRequest{})
	if err != nil {
		return false
	}
	resource, err := verifier.ProtectedResourceMetadata(ctx, oauth.ProtectedResourceMetadataRequest{})
	if err != nil {
		return false
	}
	return referenceMetadataNameEachOther(authorization.Metadata, resource.Metadata)
}

// referenceMetadataNameEachOther reports whether the authorization server lists
// the resource and the resource lists that authorization server's issuer.
func referenceMetadataNameEachOther(authorization oauth.DiscoveryOauthMetadata, resource oauth.ProtectedResourceMetadata) bool {
	return resource.Resource != "" && authorization.Issuer != "" &&
		slices.Contains(authorization.ProtectedResources, resource.Resource) &&
		slices.Contains(resource.AuthorizationServers, authorization.Issuer)
}

// OAuthResourceChallenger returns the RFC 6750 challenger for the protected
// resource whose RFC 9728 document this server mounts, for an application's
// own protected routes. It is created only with that mounted route, so its
// resource_metadata pointers fetch the served document. Without the
// ComposeStoresWithOAuthResourceVerification route it returns
// UnavailableError and no challenger.
func (s *Server) OAuthResourceChallenger() (*oauthhttp.ResourceChallenger, error) {
	if s == nil || s.resourceChallenger == nil {
		return nil, identity.UnavailableError{}
	}
	return s.resourceChallenger, nil
}

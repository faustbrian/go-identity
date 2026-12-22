package reference

import (
	"context"
	"net/url"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauthserver"
)

func (s *Server) oauthConfidentialOIDCFeatures(network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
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
	browser, err := browserFeature(context.Background(), oauthhttp.FeatureConfig{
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
		browser, err = oauthhttp.NewFeatureWithOAuthDiscovery(context.Background(), browser, oauthhttp.OAuthDiscoveryConfig{
			Service: n.core, Network: network, SafeRate: safe, MaximumDuration: n.maximum,
		})
		if err != nil {
			if !n.public {
				_ = safe.Close()
			}
			return nil, err
		}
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
		read, err = readWithLogout(context.Background(), readConfig, oauthhttp.OIDCLogoutConfig{
			SessionCookie: n.cookie, CSRFCookie: n.logout.config.CSRFCookie, Continuation: n.logout.envelope,
			ContinuationKeyReference: n.logout.config.ContinuationKeyReference, Now: time.Now,
		})
	} else if n.humanExchange {
		read, err = oauthhttp.NewHumanExchangeOIDCReadFeature(context.Background(), readConfig)
	} else if n.public && n.claims == confidentialOIDCEmail {
		read, err = oauthhttp.NewPublicEmailOIDCReadFeature(context.Background(), readConfig)
	} else if n.public && n.claims == confidentialOIDCName {
		read, err = oauthhttp.NewPublicProfileOIDCReadFeature(context.Background(), readConfig)
	} else if n.public && n.pairwise != nil {
		read, err = oauthhttp.NewPublicPairwiseOIDCReadFeature(context.Background(), readConfig)
	} else if n.public {
		read, err = oauthhttp.NewPublicOIDCReadFeature(context.Background(), readConfig)
	} else if n.pairwise != nil {
		read, err = oauthhttp.NewPairwiseOIDCReadFeature(context.Background(), readConfig)
	} else if n.claims == confidentialOIDCEmail {
		read, err = oauthhttp.NewEmailOIDCReadFeature(context.Background(), readConfig)
	} else if n.claims == confidentialOIDCName {
		read, err = oauthhttp.NewProfileOIDCReadFeature(context.Background(), readConfig)
	} else if n.claims == confidentialOIDCPhone {
		//glippy:ignore context/no-background -- construction-time feature root, like the email and profile read features above.
		read, err = oauthhttp.NewPhoneOIDCReadFeature(context.Background(), readConfig)
	} else {
		//glippy:ignore context/no-background -- construction-time feature root, like the email and profile read features above.
		read, err = oauthhttp.NewOIDCReadFeature(context.Background(), readConfig)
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

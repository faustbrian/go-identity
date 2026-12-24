package reference

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// HTTPSessionConfiguration explicitly selects session read and self-signout.
// Transport never falls back to another credential channel. Cookie mode
// requires exact HTTPS TrustedOrigins and the native CSRF owner; bearer mode
// rejects origins. Degraded must record each emergency rate decision within
// its context. One graph-owned bounded rate.safe budget serves both routes.
// Dependencies are borrowed and callbacks must be bounded/concurrency-safe.
type HTTPSessionConfiguration struct {
	Transport            session.CredentialKind
	TrustedOrigins       []identityhttp.Origin
	RateNamespace        string
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
	// Refresh explicitly enables the primary-backed browser refresh profile.
	// Omit it to leave the operation and native rotation history unselected.
	Refresh *HTTPSessionRefreshConfiguration
	// FamilyReplayRevocation runs the native retired-token replay guard on the
	// refresh route: a rotated-away cookie presented there revokes its whole
	// session family. It requires Refresh, cookie transport and
	// Session.CanonicalFamilyCache. False leaves retired cookies merely denied.
	FamilyReplayRevocation bool
	// Enrichment optionally renders display-only fields on an authenticated
	// GET. It is not a native session owner, authority source or store.
	Enrichment *sessionhttp.GetEnrichmentConfig
	// LastLoginMethod selects the host-only display hint and its read, check
	// and clear routes. It requires the matching browser email/password
	// signin and an application that presents the configured notice.
	LastLoginMethod *session.LastLoginMethodCookieCodec
	// DurableLastLoginMethod selects authenticated, persistent last-login
	// preferences. It requires the separately selected native consent and
	// password writer, and never enables the host-only hint.
	DurableLastLoginMethod *HTTPSessionDurableLastLoginMethodConfiguration
	// Transfer selects the same-audience cross-origin browser transfer profile.
	// Nil leaves the two transfer routes and target-only bearer read unselected.
	Transfer *HTTPSessionTransferConfiguration
	// BearerIssuance selects only the original password-browser authorize,
	// one-use issue and exact target-only bearer GET profile. Nil leaves all
	// three unselected; it never enables generic bearer signin or signout.
	BearerIssuance *HTTPSessionBearerIssuanceConfiguration
	// AccountSelection selects only HTTPS switching among retained browser
	// accounts. It requires the native account-set owner and password bootstrap;
	// it does not change ordinary signin, session reads, refresh or signout.
	AccountSelection bool
	// AccountSessions also selects the active retained cookie for GET and
	// signout. An inactive selected account never falls back to a sibling.
	// This cannot coexist with ordinary-cookie refresh.
	AccountSessions bool
	// AccountEnrollment selects the original password-cookie enrollment route.
	// It requires the complete account-selected session profile.
	AccountEnrollment bool
	// AccountRebind enables fresh original-slot recovery after a lost response.
	// It requires AccountEnrollment; historical receipts are not accepted.
	AccountRebind bool
	// SelfDeviceInventory exposes own-session metadata for the exact ordinary
	// cookie. It requires Session.DeviceHistory and cannot select ambient
	// ordinary credentials alongside AccountSessions.
	SelfDeviceInventory bool
	// SelfRevoke selects POST /v1/session/revoke-one for a sibling session of
	// the same user. Password sign-in with MFA admits TOTP, OTP, recovery-code
	// and security-key sessions as callers and targets; trusted-device
	// sign-in is refused.
	SelfRevoke bool
	// CanonicalSelfRevokeLifecycle selects original-event publication only for
	// the existing ordinary-cookie sibling revoke-one route. It requires
	// SelfRevoke and Session.CanonicalLifecycleHistory. False preserves legacy
	// commands, wire and scalar publication; no cache consumer is selected.
	CanonicalSelfRevokeLifecycle bool
	// SelfRevokeSet independently enables one or both strict browser set
	// operations. Nil leaves both off; it does not change revoke-one.
	SelfRevokeSet *HTTPSessionRevokeSetConfiguration
	// LabelUpdate selects keyed label edits on the ordinary password cookie
	// profile, using the same retained DeviceHistory as inventory.
	LabelUpdate *HTTPSessionLabelUpdateConfiguration
	// CompanionCache explicitly opts in to a host-only encrypted companion
	// for ordinary cookie GET. Native signout keeps primary authority.
	CompanionCache *HTTPSessionCookieCacheConfiguration
}

// HTTPSessionRefreshConfiguration selects the exact retained issuance lookup
// and synchronizer keys and the browser-readable successor CSRF cookie. The
// existing password login, primary session reader and rate.safe owner remain
// authoritative. No cache authority or bearer fallback is selected.
type HTTPSessionRefreshConfiguration struct {
	LookupKey  session.DigestKey
	CSRFKey    session.CSRFKey
	CSRFCookie session.CSRFCookiePolicy
}

type sessionHTTPState struct {
	config           HTTPSessionConfiguration
	rate             *identityhttp.SafeRateLimiter
	lastMethodKeys   []session.CSRFKey
	accountSelection *accountSelectionHTTPState
	selfRevokeRate   *identityhttp.KeyedSecretRateLimiter
	selfDeletionRate *identityhttp.KeyedSecretRateLimiter
}

func composeSessionHTTP(c StoreConfiguration, owner *sessionState, rate *httpRateState) (*sessionHTTPState, error) {
	if c.HTTPSession == nil {
		return nil, nil
	}
	if err := validateCanonicalSessionSelfRevokeSelection(c); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "reference_http_session"}
	if c.Session == nil || owner == nil || rate == nil || c.HTTPRate == nil {
		return nil, invalid
	}
	h := *c.HTTPSession
	if h.SelfRevoke != (owner.selfRevoke != nil) {
		return nil, identity.InvalidInputError{Field: "reference_session_self_revoke"}
	}
	if (h.SelfRevokeSet != nil) != (owner.selfRevokeSet != nil) {
		return nil, identity.InvalidInputError{Field: "reference_session_self_revoke_set"}
	}
	if owner.selfRevoke != nil {
		if err := owner.selfRevoke.configureRate(c, rate); err != nil {
			return nil, err
		}
	}
	if h.SelfDeviceInventory != (owner.selfDevices != nil) {
		return nil, identity.InvalidInputError{Field: "reference_session_self_devices"}
	}
	if (h.LabelUpdate != nil) != (owner.labelUpdate != nil) {
		return nil, identity.InvalidInputError{Field: "reference_session_label_update"}
	}
	if (h.DurableLastLoginMethod != nil) != (owner.lastLogin != nil && owner.lastLogin.http != nil) {
		return nil, identity.InvalidInputError{Field: "reference_http_session_durable_last_login"}
	}
	if (h.CompanionCache != nil) != (owner.cookieCompanion != nil) {
		return nil, identity.InvalidInputError{Field: "reference_session_cookie_cache"}
	}
	if h.AccountSessions && (!h.AccountSelection || owner.refresh != nil) {
		return nil, identity.InvalidInputError{Field: accountSelectionHTTPField}
	}
	if h.AccountEnrollment && !h.AccountSessions {
		return nil, identity.InvalidInputError{Field: accountSelectionHTTPField}
	}
	if h.AccountRebind && !h.AccountEnrollment {
		return nil, identity.InvalidInputError{Field: accountSelectionHTTPField}
	}
	if (h.Refresh != nil) != (owner.refresh != nil) || h.Refresh != nil && h.Transport != session.CredentialCookie {
		return nil, invalid
	}
	if err := validateSessionFamilyReplayHTTP(c); err != nil {
		return nil, err
	}
	h.Refresh = nil        // The native owner holds the validated immutable selection.
	h.Transfer = nil       // Native transfer owners retain their frozen selection.
	h.BearerIssuance = nil // Native issuance owners retain their frozen selection.
	h.LabelUpdate = nil
	h.SelfRevokeSet = nil          // The native owner retains the validated selection.
	h.DurableLastLoginMethod = nil // The native owner holds the validated selection and key configuration.
	h.CompanionCache = nil
	switch h.Transport {
	case session.CredentialCookie:
		if owner.cookie == nil || len(h.TrustedOrigins) == 0 || len(h.TrustedOrigins) > 128 {
			return nil, invalid
		}
	case session.CredentialBearer:
		if owner.bearer == nil || len(h.TrustedOrigins) != 0 {
			return nil, invalid
		}
	default:
		return nil, invalid
	}
	h.TrustedOrigins = slices.Clone(h.TrustedOrigins)
	if h.Enrichment != nil {
		display := *h.Enrichment
		display.Config.Schema.FieldNames = slices.Clone(display.Config.Schema.FieldNames)
		h.Enrichment = &display
	}
	var lastMethodKeys []session.CSRFKey
	if h.LastLoginMethod != nil {
		if h.Transport != session.CredentialCookie || !h.LastLoginMethod.Allows("password") ||
			c.HTTPPasswordSignin == nil || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil ||
			c.PasswordSignin.Native.Issuance.Cookie != owner.config.Cookie ||
			!slices.Contains(h.TrustedOrigins, identityhttp.Origin(c.PasswordSignin.PreAuth.Origin)) ||
			len(c.Session.CSRFKeys) == 0 || len(c.Session.CSRFKeys) > 16 {
			return nil, identity.InvalidInputError{Field: "reference_http_session_last_method"}
		}
		lastMethodKeys = slices.Clone(c.Session.CSRFKeys)
	}
	limiter, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: rate.backend, Namespace: h.RateNamespace, Now: time.Now, Degraded: h.Degraded, MaximumDuration: c.HTTPRate.MaximumDuration, EmergencyMaximumKeys: h.EmergencyMaximumKeys})
	if err != nil {
		return nil, invalid
	}
	selection, err := composeAccountSelectionHTTP(c, h, owner, rate)
	if err != nil {
		_ = limiter.Close()
		return nil, err
	}
	state := &sessionHTTPState{config: h, rate: limiter, lastMethodKeys: lastMethodKeys, accountSelection: selection}
	if owner.selfRevoke != nil {
		state.selfRevokeRate = owner.selfRevoke.rate
	} else if owner.selfRevokeSet != nil {
		state.selfRevokeRate, err = newSessionSelfRevokeRate(c, rate, owner.selfRevokeSet.now)
		if err != nil {
			state.close()
			return nil, err
		}
	}
	if c.SelfDeletion != nil && c.SelfDeletion.HTTP != nil {
		if c.Session.Native.Execution.Clock == nil {
			state.close()
			return nil, identity.InvalidInputError{Field: "reference_self_deletion_http"}
		}
		state.selfDeletionRate, err = identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: rate.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey, Now: c.Session.Native.Execution.Clock.Now, MaximumDuration: c.HTTPRate.MaximumDuration})
		if err != nil {
			state.close()
			return nil, identity.InvalidInputError{Field: "reference_self_deletion_http"}
		}
	}
	return state, nil
}

func (s *sessionHTTPState) close() {
	_ = s.rate.Close()
	if s.selfRevokeRate != nil {
		_ = s.selfRevokeRate.Close()
	}
	if s.selfDeletionRate != nil {
		_ = s.selfDeletionRate.Close()
	}
	if s.accountSelection != nil {
		_ = s.accountSelection.rate.Close()
	}
}

// sessionFeature combines independent native contributions under the one
// canonical owner, retaining all original browser-device and named-flow wiring.
func (s *Server) sessionFeature(network identityhttp.NetworkConfig, f FeatureSet) (*identityhttp.Feature, error) {
	preauth, err := s.preAuthFeature(network, f)
	if err != nil {
		return nil, err
	}
	admin, err := s.adminSessionListOps(network)
	if err != nil {
		return nil, err
	}
	revoke, err := s.adminSessionRevokeOps(network)
	if err != nil {
		return nil, err
	}
	admin = append(admin, revoke...)
	revokeAll, err := s.adminSessionRevokeAllOps(network)
	if err != nil {
		return nil, err
	}
	admin = append(admin, revokeAll...)
	h := s.state.features.httpSession
	if h == nil {
		if len(admin) == 0 {
			return preauth, nil
		}
		if preauth != nil {
			admin = append(admin, preauth.Operations()...)
		}
		feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/session", Operations: admin})
		return &feature, err
	}
	owner := s.state.features.session
	if owner == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_session"}
	}
	c := sessionhttp.SignOutConfig{GetConfig: sessionhttp.GetConfig{
		Network: network, Sessions: owner.reader, Rate: h.rate, Transport: h.config.Transport,
		Cookie: owner.config.Cookie, Now: time.Now, MaximumDuration: owner.config.MaximumDuration,
		Enrichment: h.config.Enrichment, CompanionCache: owner.cookieCompanion,
	}, TrustedOrigins: h.config.TrustedOrigins}
	if h.config.AccountSessions {
		selected := h.accountSelection.readSelection(owner.accountSets)
		c.AccountSet = &selected
	}
	if transfer := s.state.features.sessionTransfer; transfer != nil {
		c.Transferred = &sessionhttp.TransferredGetSelection{Origin: transfer.target, Sessions: transfer.reader}
	}
	if owner.cache != nil {
		c.ReadOnly, err = f.Sessions()
		if err != nil {
			return nil, err
		}
	}
	c.Anonymous, err = s.anonymousGetSelection()
	if err != nil {
		return nil, err
	}
	if h.config.Transport == session.CredentialCookie {
		c.CookieSignOut = owner.cookie
		if social := s.state.features.socialOAuth; social != nil && social.signin != nil && social.http != nil && social.http.Callback {
			policy := social.signin.csrfCookie
			c.CSRFCookie = &policy
		}
		if enterprise := s.state.features.enterpriseOIDC; enterprise != nil && enterprise.preauth != nil {
			policy := enterprise.csrfCookie
			c.CSRFCookie = &policy
		}
		if enterprise := s.state.features.enterpriseOAuth2; enterprise != nil && enterprise.preauth != nil {
			policy := enterprise.csrfCookie
			c.CSRFCookie = &policy
		}
		if enterprise := s.state.features.enterpriseSAML; enterprise != nil && enterprise.http != nil {
			policy := enterprise.http.CSRFCookie
			c.CSRFCookie = &policy
		}
		if oneTap := s.state.features.oneTap; oneTap != nil && oneTap.http.EnableCallback {
			policy := oneTap.csrfCookie
			if c.CSRFCookie != nil {
				existing, existingErr := c.CSRFCookie.DeletionAttributes()
				selected, selectedErr := policy.DeletionAttributes()
				if existingErr != nil || selectedErr != nil || existing.String() != selected.String() {
					return nil, identity.InvalidInputError{Field: oneTapReferenceField}
				}
			}
			c.CSRFCookie = &policy
		}
		if preview := s.state.features.oauthProxyPreview; preview != nil && preview.http != nil {
			policy := preview.signin.csrfCookie
			if c.CSRFCookie != nil {
				existing, existingErr := c.CSRFCookie.DeletionAttributes()
				selected, selectedErr := policy.DeletionAttributes()
				if existingErr != nil || selectedErr != nil || existing.String() != selected.String() {
					return nil, identity.InvalidInputError{Field: "reference_http_oauth_proxy_preview"}
				}
			}
			c.CSRFCookie = &policy
		}
	} else {
		c.BearerSignOut = owner.bearer
	}
	if selected := owner.refresh; selected != nil {
		if c.CSRFCookie != nil && *c.CSRFCookie != selected.csrfCookie {
			return nil, identity.InvalidInputError{Field: "reference_http_session_refresh"}
		}
		c.CSRFCookie = &selected.csrfCookie
	}
	native, err := sessionhttp.NewFeature(c)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_http_session_native_feature"}
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{native}})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_http_session_descriptors"}
	}
	if err := s.selectSessionBearerIssuanceGet(network, c.GetConfig, ops); err != nil {
		return nil, err
	}
	if h.config.SelfDeviceInventory {
		cookie, err := owner.config.Cookie.DeletionAttributes()
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_session_self_devices"}
		}
		config := sessionhttp.SelfSessionListConfig{
			Network: network, OriginalCookieName: cookie.Name, Native: owner.selfDevices, Rate: h.rate,
			Now: owner.selfDevicesClock, MaximumDuration: owner.config.MaximumDuration,
		}
		var inventory identityhttp.OperationDescriptor
		if h.config.SelfRevoke {
			inventory, err = sessionhttp.NewVersionedSelfSessionListOperation(config, owner.selfDevices)
		} else {
			inventory, err = sessionhttp.NewSelfSessionListOperation(config)
		}
		if err != nil {
			return nil, err
		}
		ops = append(ops, inventory)
	}
	if selected := owner.labelUpdate; selected != nil {
		update, err := selected.operation(network, owner.config.Cookie, h.config.TrustedOrigins, h.rate, owner.config.MaximumDuration)
		if err != nil {
			return nil, err
		}
		ops = append(ops, update)
	}
	if selected := owner.selfRevoke; selected != nil {
		revoke, err := selected.operation(network, owner.config.Cookie, h.config.TrustedOrigins, owner.config.MaximumDuration)
		if err != nil {
			return nil, err
		}
		ops = append(ops, revoke)
	}
	if selected := owner.selfRevokeSet; selected != nil {
		revoke, err := selected.operations(network, owner.config.Cookie, c.CSRFCookie, h.config.TrustedOrigins, h.selfRevokeRate)
		if err != nil {
			return nil, err
		}
		ops = append(ops, revoke...)
	}
	if selected := owner.refresh; selected != nil {
		get := c.GetConfig
		// The cache may serve ordinary GETs, but rotation must get current
		// admission from the same primary reader as its native executor.
		get.ReadOnly = nil
		get.Anonymous = nil
		get.Enrichment = nil
		get.Transferred = nil
		refresh, err := sessionhttp.NewRefreshOperation(sessionhttp.RefreshConfig{
			GetConfig: get, Executor: selected.executor, Rotation: selected.rotation,
			CSRFKey: selected.csrfKey, CSRFKeys: selected.csrfKeys, CSRFCookie: selected.csrfCookie,
			TrustedOrigins: h.config.TrustedOrigins,
		})
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_http_session_refresh"}
		}
		if h.config.FamilyReplayRevocation {
			refresh.Handler, err = s.guardSessionFamilyReplay(network, owner.config.Cookie, h.config.TrustedOrigins, refresh.Route.Path, refresh.Handler)
			if err != nil {
				return nil, err
			}
		}
		ops = append(ops, refresh)
	}
	if h.config.LastLoginMethod != nil {
		methods, err := sessionhttp.NewLastLoginMethodFeature(sessionhttp.LastLoginMethodConfig{
			Network: network, Sessions: owner.reader, Rate: h.rate, Cookie: owner.config.Cookie,
			Codec: h.config.LastLoginMethod, TrustedOrigins: h.config.TrustedOrigins, CSRFKeys: h.lastMethodKeys,
			Now: time.Now, MaximumDuration: owner.config.MaximumDuration,
		})
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_http_session_last_method"}
		}
		ops = append(ops, methods.Operations()...)
	}
	if owner.lastLogin != nil && owner.lastLogin.http != nil {
		methods, err := owner.lastLogin.http.feature(network, owner.config.Cookie, h.config.TrustedOrigins, h.rate, owner.config.MaximumDuration)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_http_session_durable_last_login"}
		}
		ops = append(ops, methods.Operations()...)
	}
	transfer, err := s.sessionTransferOperations(network)
	if err != nil {
		return nil, err
	}
	ops = append(ops, transfer...)
	bearerIssuance, err := s.sessionBearerIssuanceOperations(network)
	if err != nil {
		return nil, err
	}
	ops = append(ops, bearerIssuance...)
	if h.accountSelection != nil {
		op, err := h.accountSelection.operation(network, owner.accountSets)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
		if h.config.AccountEnrollment {
			enroll, err := h.accountSelection.enrollment(network, owner.accountSets, owner.config.Cookie)
			if err != nil {
				return nil, err
			}
			ops = append(ops, enroll)
		}
		if h.config.AccountRebind {
			rebind, err := h.accountSelection.rebind(network, owner.accountSets, owner.config.Cookie)
			if err != nil {
				return nil, err
			}
			ops = append(ops, rebind)
		}
	}
	for i := range ops {
		ops[i].Handler = s.guardSessionLifetime(ops[i].Handler)
	}
	if preauth != nil {
		flow, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{*preauth}})
		if err != nil {
			return nil, err
		}
		ops = append(ops, flow...)
	}
	ops = append(ops, admin...)
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/session", Operations: ops})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_http_session_combined_feature"}
	}
	return &feature, err
}

// Concrete HTTP owner handles cannot use the guarded public port. Join their
// complete request to graph custody so shutdown cancels and drains owner IO.
func (s *Server) guardSessionLifetime(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, done, err := s.state.enterFeature(r.Context(), true)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "{\"error\":\"unavailable\"}\n")
			return
		}
		defer done()
		next.ServeHTTP(w, r.Clone(ctx))
	})
}

// Format redacts deployment callbacks and policy.
func (HTTPSessionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HTTPSessionConfiguration(redacted)")
}

// MarshalJSON denies implicit configuration export.
func (HTTPSessionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit configuration export.
func (HTTPSessionConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

package reference

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/i18n"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	passkeypg "github.com/faustbrian/go-passkey/postgres"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

func TestLocalePreferenceHTTPReadOnlyUsesSelectedNativeOwnerWithoutPassword(t *testing.T) {
	for _, profile := range []LocalePreferenceReadProfile{LocalePreferenceReadOTP, LocalePreferenceReadPasskey} {
		name := "OTP"
		if profile == LocalePreferenceReadPasskey {
			name = "passkey"
		}
		t.Run(name, func(t *testing.T) {
			c, deps, sessions, rate, authority := localeReadCompositionFixture(t, profile)
			selected, err := composeLocalePreferenceReadOnly(c, deps, &LocalePreferenceReadOnlyConfiguration{Profile: profile}, sessions, authority)
			if err != nil || selected == nil || selected.reader == nil || selected.sessions == nil {
				t.Fatal("explicit native reader required a password owner or database IO", err)
			}
			compose := func() (*localePreferencesHTTPState, error) {
				return composeLocalePreferencesHTTP(c, nil, sessions, &httpRateState{}, &sessionHTTPState{rate: rate}, nil, nil, nil, nil, selected)
			}
			owner, err := compose()
			if err != nil || owner == nil || owner.readOnly != selected || owner.rate != rate || owner.ownedRate || !owner.get || owner.set {
				t.Fatal("GET-only native composition did not borrow the selected shared rate owner", err)
			}
			c.HTTPLocalePreferences.Set = true
			c.HTTPLocalePreferences.TrustedOrigins = []identityhttp.Origin{"https://locale.example"}
			if owner, err := compose(); owner != nil || err == nil {
				t.Fatal("read-only profile enabled password PUT")
			}
			c.HTTPLocalePreferences.Set = false
			c.HTTPLocalePreferences.TrustedOrigins = nil
			c.HTTPLocalePreferences.Get = false
			if owner, err := compose(); owner != nil || err == nil {
				t.Fatal("native profile selected no operation")
			}
		})
	}
}

func TestLocalePreferenceHTTPDefaultKeepsPasswordReadWriteSelection(t *testing.T) {
	c, _, sessions, rate, _ := localeReadCompositionFixture(t, LocalePreferenceReadOTP)
	c.HTTPLocalePreferences = &HTTPLocalePreferencesConfiguration{Get: true, Set: true, TrustedOrigins: []identityhttp.Origin{"https://locale.example"}}
	owner, err := composeLocalePreferencesHTTP(c, &localePreferenceState{}, sessions, &httpRateState{}, &sessionHTTPState{rate: rate}, nil, nil, nil, nil, nil)
	if err != nil || owner == nil || owner.readOnly != nil || !owner.get || !owner.set || owner.rate != rate {
		t.Fatal("unselected native profile changed password GET/PUT composition", err)
	}
	if owner, err := composeLocalePreferencesHTTP(c, nil, sessions, &httpRateState{}, &sessionHTTPState{rate: rate}, nil, nil, nil, nil, nil); owner != nil || err == nil {
		t.Fatal("legacy profile silently bypassed its password preference owner")
	}
}

func TestLocalePreferenceReadOnlyHTTPStartupAndDispatch(t *testing.T) {
	native, _, bearer, _ := localeReadNativeFixture(t)
	c, deps, features := serverFixture(t)
	c.HTTP.Network.TenantHosts = []identityhttp.TenantHost{{Host: "locale.example", TenantID: "locale-tenant"}}
	c.Tenant.Resolver = serverTenantFunc(func(context.Context) (identity.TenantID, error) { return "locale-tenant", nil })
	features.state.tenants = map[string]*tenantRecovery{"locale-tenant": {}}
	features.state.features.ready = true
	features.state.features.timeout = time.Second
	native.owner.get = true
	native.owner.cookieName = "__Host-session"
	native.owner.readOnly = native.selected
	features.state.features.httpLocalePreferences = native.owner
	native.selected.reader = localeReadProjection(func(ctx context.Context, credential authentication.BearerCredential, key i18n.PreferenceKey) (i18n.Preference, error) {
		if key.TenantID != "locale-tenant" || key.SubjectID != "locale-user" || credential.Token() != bearer.Token() {
			t.Fatal("HTTP composition lost selected native subject custody")
		}
		return i18n.Preference{TenantID: key.TenantID, SubjectID: key.SubjectID, Locale: "fi", ConsentNoticeVersion: 7, Version: 2}, nil
	})
	server, err := NewServer(c, deps, features)
	if err != nil || server == nil {
		t.Fatal("selected native locale graph could not construct without a password preference factory", err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://locale.example/v1/i18n/preference", nil)
	request.RequestURI = "/v1/i18n/preference"
	request.RemoteAddr = "127.0.0.1:1234"
	request.AddCookie(&http.Cookie{Name: "__Host-session", Value: bearer.Token()})
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	var result map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || response.Code != http.StatusOK || result["locale"] != "fi" || result["version"] != "2" || result["noticeVersion"] != "7" {
		t.Fatal("selected GET fell back to the unavailable password factory", err, response.Code)
	}
	if response.Header().Get("Cache-Control") != "no-store" || len(response.Result().Cookies()) != 0 {
		t.Fatal("saved-language read became cacheable or issued credentials")
	}
}

func TestLocalePreferenceReadOnlyNeverTriesAnotherSessionProfile(t *testing.T) {
	for _, sourceMethod := range []session.AuthenticationKind{session.AuthenticationVerified, session.AuthenticationOTP} {
		name := "password-is-not-OTP"
		if sourceMethod == session.AuthenticationOTP {
			name = "OTP-is-not-verified-session"
		}
		t.Run(name, func(t *testing.T) {
			native, facts, bearer, now := localeReadNativeFixture(t)
			token, err := session.ParseToken(bearer.Token())
			if err != nil {
				t.Fatal(err)
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				t.Fatal(err)
			}
			request := session.GetRequest{TenantID: facts.TenantID(), Credential: credential}
			original, err := native.selected.sessions.Get(t.Context(), request)
			if err != nil || original.ValidateAt(now.value) != nil {
				t.Fatal("original stored-session observation is not authenticated", err)
			}
			record := original.Session
			selectedMethod := session.AuthenticationVerified
			if sourceMethod == session.AuthenticationVerified {
				selectedMethod = session.AuthenticationOTP
				spec, err := record.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, CredentialID: "stored-password", CredentialVersion: 1, ProofVersion: 1,
					Proof: auth.Proof{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Tenant: string(spec.TenantID), Subject: string(spec.UserID), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: spec.Audience, IssuedAt: spec.IssuedAt.Add(-time.Minute), ExpiresAt: spec.IssuedAt.Add(time.Minute)}}
				record, err = session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
			}
			binding, err := record.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			key, err := session.NewDigestKey(1, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			config := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: binding.Audience, Clock: now, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}
			// These are stored projections at the selected-session seam, not signed
			// issuance or proof of the PostgreSQL passkey/RP authority checks.
			observer := localeReadSessionObserver(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
				return session.SessionObservation{Session: record, Current: binding.Authority, Active: true, ReadStartedAt: now.value, ValidUntil: now.value.Add(20 * time.Second)}, nil
			})
			other, err := session.NewMethodSessionService(observer, config, sourceMethod)
			if err != nil {
				t.Fatal(err)
			}
			accepted, err := other.Get(t.Context(), request)
			if err != nil || accepted.ValidateAt(now.value) != nil {
				t.Fatal("opposite profile did not accept its own valid stored observation", err)
			}
			native.owner.sessions = other
			native.selected.sessions, err = session.NewMethodSessionService(observer, config, selectedMethod)
			if err != nil {
				t.Fatal(err)
			}
			native.selected.reader = localeReadProjection(func(context.Context, authentication.BearerCredential, i18n.PreferenceKey) (i18n.Preference, error) {
				t.Fatal("opposite credential reached saved-language disclosure")
				return i18n.Preference{}, nil
			})
			result, err := native.GetLocalePreference(t.Context(), facts, sessionhttp.LocalePreferenceGetInput{Bearer: bearer})
			if !errors.Is(err, sessionhttp.LocalePreferenceDeniedError{}) || result != (sessionhttp.LocalePreferenceResult{}) {
				t.Fatal("selected native denial tried the other accepted session profile", err)
			}
		})
	}
}

func localeReadCompositionFixture(t *testing.T, profile LocalePreferenceReadProfile) (StoreConfiguration, ReferenceDependencies, *sessionState, *identityhttp.SafeRateLimiter, sessionpg.PasskeySessionAuthority) {
	t.Helper()
	native, _, _, now := localeReadNativeFixture(t)
	_, deps, _ := serverFixture(t)
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	repository := sessionpg.Config{Schema: "locale_sessions", MaximumDuration: 50 * time.Millisecond}
	issuer := session.IssuerConfig{LookupKey: key, Cookie: cookie}
	configuration := sessionpg.SignOutServiceConfig{
		Cookie: cookie, MaximumDuration: time.Second,
		Execution: sessionpg.IssueExecutorConfig{Repository: repository, Clock: now, Authorization: &serverNoCallPolicy{}, PolicyVersion: 9,
			Profile: sessionpg.IssueAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "locale-app", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}},
		Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "locale-app", MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}},
	}
	c := StoreConfiguration{Session: &SessionConfiguration{Native: configuration}, HTTPRate: &HTTPRateConfiguration{}, HTTPLocalePreferences: &HTTPLocalePreferencesConfiguration{Get: true}}
	var authority sessionpg.PasskeySessionAuthority
	if profile == LocalePreferenceReadOTP {
		c.OTP = &OTPSendConfiguration{Signin: &otppg.SigninConfig{Session: repository, Profile: sessionpg.OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "locale-app"}, Issuer: issuer}}
	} else {
		c.Session.Passkey = true
		c.Passkey = &PasskeyConfiguration{RPNamespace: "locale-rp", Issuer: issuer}
		authority, err = passkeypg.NewSessionAuthority(deps.PostgreSQL, passkeypg.SessionAuthorityConfig{TenantID: "locale-tenant", RPNamespace: "locale-rp", RPID: "locale.example", MaximumDuration: time.Second})
		if err != nil {
			t.Fatal(err)
		}
	}
	return c, deps, &sessionState{reader: native.selected.sessions.(*session.SessionService), config: configuration}, native.owner.rate, authority
}

func TestLocalePreferenceReadOnlyRejectsUnselectedNativeProfiles(t *testing.T) {
	for _, test := range []struct {
		name    string
		profile LocalePreferenceReadProfile
	}{{"no profile", 0}, {"absent OTP issuer", LocalePreferenceReadOTP}, {"absent passkey issuer", LocalePreferenceReadPasskey}, {"unknown profile", 255}} {
		t.Run(test.name, func(t *testing.T) {
			selected := &LocalePreferenceReadOnlyConfiguration{Profile: test.profile}
			state, err := composeLocalePreferenceReadOnly(StoreConfiguration{}, ReferenceDependencies{}, selected, nil, nil)
			if state != nil || !errors.Is(err, identity.InvalidInputError{Field: "reference_locale_preference_read_only"}) {
				t.Fatal("an absent native issuer must not select locale authentication", err)
			}
		})
	}
	if state, err := composeLocalePreferenceReadOnly(StoreConfiguration{}, ReferenceDependencies{}, nil, nil, nil); state != nil || err != nil {
		t.Fatal("unselected locale reader changed the default graph", err)
	}
}

type localeReadSessionObserver func(context.Context, session.SessionLookup) (session.SessionObservation, error)

func (f localeReadSessionObserver) ObserveSession(ctx context.Context, lookup session.SessionLookup) (session.SessionObservation, error) {
	return f(ctx, lookup)
}

type localeReadProjection func(context.Context, authentication.BearerCredential, i18n.PreferenceKey) (i18n.Preference, error)

func (f localeReadProjection) Read(ctx context.Context, bearer authentication.BearerCredential, key i18n.PreferenceKey) (i18n.Preference, error) {
	return f(ctx, bearer, key)
}

type localeReadUnavailableRate struct{}

func (localeReadUnavailableRate) Name() string { return "unavailable-test-owner" }
func (localeReadUnavailableRate) Admit(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, ratelimit.ErrUnavailable
}
func (localeReadUnavailableRate) AdmitStrict(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, ratelimit.ErrUnavailable
}

func TestLocalePreferenceReadOnlyPreservesOriginalObservationThroughDisclosure(t *testing.T) {
	for _, outcome := range []string{"saved", "absent", "denied", "unavailable", "expires-before-saved", "expires-before-absence", "canceled-during-read"} {
		t.Run(outcome, func(t *testing.T) {
			native, facts, bearer, now := localeReadNativeFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			native.selected.reader = localeReadProjection(func(ctx context.Context, credential authentication.BearerCredential, key i18n.PreferenceKey) (i18n.Preference, error) {
				if credential.Token() != bearer.Token() || key.TenantID != "locale-tenant" || key.SubjectID != "locale-user" {
					t.Fatal("read did not retain the exact native subject and credential")
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("unbounded preference disclosure")
				}
				if outcome == "expires-before-saved" || outcome == "expires-before-absence" {
					now.value = now.value.Add(20 * time.Second)
				}
				if outcome == "canceled-during-read" {
					cancel()
				}
				if outcome == "absent" || outcome == "expires-before-absence" {
					return i18n.Preference{}, i18n.PreferenceNotFoundError{}
				}
				if outcome == "denied" {
					return i18n.Preference{}, i18n.PreferenceDeniedError{}
				}
				if outcome == "unavailable" {
					return i18n.Preference{}, i18n.PreferenceUnavailableError{}
				}
				return i18n.Preference{TenantID: key.TenantID, SubjectID: key.SubjectID, Locale: "fi", Version: 2, ConsentNoticeVersion: 7}, nil
			})
			result, err := native.GetLocalePreference(ctx, facts, sessionhttp.LocalePreferenceGetInput{Bearer: bearer})
			switch outcome {
			case "saved":
				if err != nil || result.Locale != "fi" || result.Version != 2 || result.NoticeVersion != 7 {
					t.Fatal("saved language was not returned unchanged", err)
				}
			case "absent":
				if !errors.Is(err, sessionhttp.LocalePreferenceNotFoundError{}) || result != (sessionhttp.LocalePreferenceResult{}) {
					t.Fatal("authoritative absence became a negotiated default", err)
				}
			case "canceled-during-read":
				if err == nil || result != (sessionhttp.LocalePreferenceResult{}) {
					t.Fatal("canceled read disclosed a preference")
				}
			case "unavailable":
				if !errors.Is(err, sessionhttp.LocalePreferenceUnavailableError{}) || result != (sessionhttp.LocalePreferenceResult{}) {
					t.Fatal("unavailable preference owner became a fallback", err)
				}
			case "denied":
				if !errors.Is(err, sessionhttp.LocalePreferenceDeniedError{}) || result != (sessionhttp.LocalePreferenceResult{}) {
					t.Fatal("denied preference owner became a fallback", err)
				}
			default:
				if !errors.Is(err, sessionhttp.LocalePreferenceDeniedError{}) || result != (sessionhttp.LocalePreferenceResult{}) {
					t.Fatal("original exclusive observation deadline was renewed", err)
				}
			}
		})
	}
}

func TestLocalePreferenceReadOnlyRejectsForgedAdmissionAndClosedGraph(t *testing.T) {
	for _, scenario := range []string{"forged", "closed", "invalid-network", "malformed-cookie", "rate-denied"} {
		t.Run(scenario, func(t *testing.T) {
			native, facts, bearer, _ := localeReadNativeFixture(t)
			if scenario == "closed" {
				native.features.state.closed = true
			}
			if scenario == "forged" {
				native.selected.sessions = localeReadSessionGetter(func(context.Context, session.GetRequest) (session.GetResult, error) {
					return session.GetResult{Authenticated: true}, nil
				})
			}
			if scenario == "invalid-network" {
				facts = identityhttp.NetworkFacts{}
			}
			if scenario == "malformed-cookie" {
				bearer = authentication.NewBearerCredential("not-a-session")
			}
			if scenario == "rate-denied" {
				if err := native.owner.rate.Close(); err != nil {
					t.Fatal(err)
				}
			}
			native.selected.reader = localeReadProjection(func(context.Context, authentication.BearerCredential, i18n.PreferenceKey) (i18n.Preference, error) {
				t.Fatal("denied admission reached durable preference disclosure")
				return i18n.Preference{}, nil
			})
			result, err := native.GetLocalePreference(t.Context(), facts, sessionhttp.LocalePreferenceGetInput{Bearer: bearer})
			if err == nil || result != (sessionhttp.LocalePreferenceResult{}) {
				t.Fatal("invalid custody disclosed a locale")
			}
		})
	}
}

type localeReadSessionGetter func(context.Context, session.GetRequest) (session.GetResult, error)

func (f localeReadSessionGetter) Get(ctx context.Context, r session.GetRequest) (session.GetResult, error) {
	return f(ctx, r)
}

func localeReadNativeFixture(t *testing.T) (localePreferenceReadOnlyHTTPNative, identityhttp.NetworkFacts, authentication.BearerCredential, *localeCookieTestClock) {
	t.Helper()
	now := &localeCookieTestClock{value: time.Unix(1_800_000_000, 0).UTC()}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(key, "locale-tenant")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 15 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "locale-otp-challenge", AttemptID: "AwMDAwMDAwMDAwMDAwMDAw", IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentifierKind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: now.value.Add(-3 * time.Minute), ValidUntil: now.value.Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithOTP(session.SessionSpec{TenantID: "locale-tenant", UserID: "locale-user", SessionID: "locale-otp-session", FamilyID: "locale-otp-family", Audience: "locale-app", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: now.value.Add(-2 * time.Minute), LastActivityAt: now.value, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationOTP}}, metadata)
	if err != nil {
		t.Fatal(err)
	}
	// This is an owned-reader storage observation, not signed OTP issuance.
	observation := session.SessionObservation{Session: record, Current: authority, Active: true, ReadStartedAt: now.value, ValidUntil: now.value.Add(20 * time.Second)}
	sessions, err := session.NewSelectedProfileSessionService(localeReadSessionObserver(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
		return observation, nil
	}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "locale-app", Clock: now, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, []session.AuthenticationKind{session.AuthenticationOTP}, "test-locale-otp")
	if err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: localeReadUnavailableRate{}, Namespace: "test-locale", Now: now.Now, MaximumDuration: time.Second, EmergencyMaximumKeys: 16, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	network, err := identityhttp.NewNetworkResolver(identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 8192, MaximumURLBytes: 1024, MaximumBodyBytes: 1024, MaximumDecodedBytes: 1024, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "locale.example", TenantID: "locale-tenant"}}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "https://locale.example/v1/i18n/preference", nil)
	request.RequestURI = "/v1/i18n/preference"
	request.RemoteAddr = "127.0.0.1:1234"
	facts, err := network.Resolve(request)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	state := &storeState{lifetime: lifetime, tenants: map[string]*tenantRecovery{"locale-tenant": {}}, features: &featureState{composed: true, ready: true, timeout: time.Second}}
	native := localePreferenceReadOnlyHTTPNative{features: FeatureSet{state: state}, owner: &localePreferencesHTTPState{rate: rate}, selected: &localePreferenceReadOnlyState{sessions: sessions, now: now.Now, maximum: time.Second}}
	return native, facts, authentication.NewBearerCredential(wire), now
}

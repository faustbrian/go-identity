package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionvalkey "github.com/faustbrian/go-identity/session/valkey"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// These in-package selections exercise composition only, not native proof
// production. Real settlement must use the original nine authoritative owners.
func finalizationDeletionSelection(t *testing.T) (*SSOProviderDeletionFinalizationConfiguration, *featureState) {
	t.Helper()
	_, scope := providerDeletionSelectionConfiguration()
	owner := &ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(scope)}
	sessions := &ssoProviderDeletionSessionState{owner: owner, login: &ssopg.ProviderLoginService{}}
	cache := &sessionCacheState{native: &sessionvalkey.Cache{}}
	org := &ssoProviderDeletionOrganizationState{owner: owner}
	auth := &ssoProviderDeletionAuthorizationState{owner: org}
	return &SSOProviderDeletionFinalizationConfiguration{Authorization: scope.Deletion.Authorization}, &featureState{
		composed: true, timeout: time.Second, session: &sessionState{cache: cache},
		ssoProviderDeletion: owner, ssoProviderDeletionSession: sessions,
		ssoProviderDeletionSessionCache: &ssoProviderDeletionSessionCacheState{sessions: sessions, cache: cache, apply: true},
		ssoProviderDeletionAudit:        &ssoProviderDeletionAuditState{owner: owner},
		ssoProviderDeletionOrganization: org, ssoProviderDeletionAuthorization: auth,
		ssoProviderDeletionAuthorizationCache: &ssoProviderDeletionAuthorizationCacheState{owner: auth},
		ssoProviderDeletionSCIM:               &ssoProviderDeletionSCIMState{owner: owner},
		ssoProviderDeletionSCIMOrganization:   &ssoProviderDeletionSCIMOrganizationState{retirement: &ssoProviderDeletionSCIMState{owner: owner}},
		ssoProviderDeletionOIDCCredential:     &ssoProviderDeletionOIDCCredentialState{owner: owner},
	}
}

func TestSSOProviderDeletionFinalizationRequiresExactSelectedOwners(t *testing.T) {
	if got, err := composeSSOProviderDeletionFinalization(nil, nil); got != nil || err != nil {
		t.Fatal("omission selected settlement", err)
	}
	c, f := finalizationDeletionSelection(t)
	if got, err := composeSSOProviderDeletionFinalization(c, nil); got != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("missing owner graph acquired authority", err)
	}
	selected, err := composeSSOProviderDeletionFinalization(c, f)
	if err != nil || selected == nil || selected.owners.deletion != f.ssoProviderDeletion {
		t.Fatal("lost original authority", err)
	}
	c.Authorization = nil
	if nilServerDependency(selected.config.Authorization) {
		t.Fatal("caller changed sealed finalization policy")
	}
	for name, invalidate := range map[string]func(*SSOProviderDeletionFinalizationConfiguration, *featureState){
		"policy": func(c *SSOProviderDeletionFinalizationConfiguration, _ *featureState) { c.Authorization = nil },
		"typed-nil-policy": func(c *SSOProviderDeletionFinalizationConfiguration, _ *featureState) {
			c.Authorization = (*selectionOnlyProviderDeleteAuthorization)(nil)
		},
		"deletion": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) { f.ssoProviderDeletion = nil },
		"session": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSession = nil
		},
		"login-custody": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSession.login = nil
		},
		"session-origin": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSession.owner = &ssoProviderDeletionState{}
		},
		"session-cache": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSessionCache = nil
		},
		"cache-application": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSessionCache.apply = false
		},
		"cache-origin": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.session.cache = &sessionCacheState{}
		},
		"cache-sessions": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSessionCache.sessions = &ssoProviderDeletionSessionState{}
		},
		"session-owner": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) { f.session = nil },
		"audit": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionAudit = nil
		},
		"audit-origin": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionAudit.owner = &ssoProviderDeletionState{}
		},
		"organization": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionOrganization = nil
		},
		"organization-origin": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionOrganization.owner = &ssoProviderDeletionState{}
		},
		"authorization": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionAuthorization = nil
		},
		"authorization-origin": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionAuthorization.owner = &ssoProviderDeletionOrganizationState{}
		},
		"authorization-cache": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionAuthorizationCache = nil
		},
		"authorization-cache-origin": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionAuthorizationCache.owner = &ssoProviderDeletionAuthorizationState{}
		},
		"scim": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSCIM = nil
		},
		"scim-origin": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSCIM.owner = &ssoProviderDeletionState{}
		},
		"scim-organization": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSCIMOrganization = nil
		},
		"scim-organization-retirement": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSCIMOrganization.retirement = nil
		},
		"scim-organization-origin": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionSCIMOrganization.retirement.owner = &ssoProviderDeletionState{}
		},
		"sso": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionOIDCCredential = nil
		},
		"sso-origin": func(_ *SSOProviderDeletionFinalizationConfiguration, f *featureState) {
			f.ssoProviderDeletionOIDCCredential.owner = &ssoProviderDeletionState{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, f := finalizationDeletionSelection(t)
			invalidate(c, f)
			if got, err := composeSSOProviderDeletionFinalization(c, f); got != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("incomplete or foreign owner graph selected terminal authority", err)
			}
		})
	}
}

func TestSSOProviderDeletionFinalizationEnforcesGraphLifetimeAndTenant(t *testing.T) {
	c, f := finalizationDeletionSelection(t)
	selected, err := composeSSOProviderDeletionFinalization(c, f)
	if err != nil {
		t.Fatal(err)
	}
	f.ssoProviderDeletionFinalization = selected
	state := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{"tenant-a": {}, "other-known": {}}, features: f}
	handle, err := (FeatureSet{state: state}).SSOProviderDeletionFinalization()
	if err != nil {
		t.Fatal(err)
	}
	r := SSOProviderDeletionSessionScope{Authentication: organization.Authentication{TenantID: "tenant-a"}, Network: netip.MustParseAddr("127.0.0.1")}
	deny := func(ctx context.Context, r SSOProviderDeletionSessionScope, want error, unavailable bool) {
		t.Helper()
		out, err := handle.Settle(ctx, r, 3, "")
		matches := errors.Is(err, want)
		if unavailable {
			matches = errors.As(err, new(identity.UnavailableError))
		}
		if !matches || !reflect.ValueOf(out).IsZero() || state.active != 0 {
			t.Fatal("disclosed terminal receipt or retained lease", err)
		}
	}
	deny(t.Context(), r, nil, true)
	f.ready = true
	foreign := r
	foreign.Authentication.TenantID = "other-known"
	deny(t.Context(), foreign, sso.ErrForbidden, false)
	foreign.Authentication.TenantID = "unknown"
	deny(t.Context(), foreign, nil, true)
	foreign = r
	foreign.Network = netip.Addr{}
	deny(t.Context(), foreign, sso.ErrForbidden, false)
	selected.owners.deletion.scope.SessionProviderID = "original-provider"
	foreign = r
	foreign.ProviderID = "foreign-provider"
	deny(t.Context(), foreign, sso.ErrForbidden, false)
	selected.owners.deletion.scope.SessionProviderID = ""
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	deny(canceled, r, context.Canceled, false)
	f.ssoProviderDeletionAudit = &ssoProviderDeletionAuditState{}
	deny(t.Context(), r, nil, true)
	f.ssoProviderDeletionAudit = selected.owners.audit
	f.ssoProviderDeletionFinalization = nil
	deny(t.Context(), r, nil, true)
	f.ssoProviderDeletionFinalization = selected
	state.closed = true
	deny(t.Context(), r, nil, true)
	if _, err := (FeatureSet{state: state}).SSOProviderDeletionFinalization(); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal(err)
	}
}

func TestSSOProviderDeletionFinalizationUnavailableAndRedacted(t *testing.T) {
	if _, err := (FeatureSet{}).SSOProviderDeletionFinalization(); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal(err)
	}
	var service *SSOProviderDeletionFinalizationService
	if out, err := service.Settle(t.Context(), SSOProviderDeletionSessionScope{}, 3, ""); !errors.As(err, new(identity.UnavailableError)) || !reflect.ValueOf(out).IsZero() {
		t.Fatal("fabricated terminal receipt", err)
	}
	for _, value := range []any{SSOProviderDeletionFinalizationConfiguration{}, &SSOProviderDeletionFinalizationService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("serialized custody", err)
		}
		if text := fmt.Sprintf("%+v", value); !strings.Contains(text, "(redacted)") {
			t.Fatal("formatted custody", text)
		}
	}
}

func TestSSOProviderDeletionFinalizationDefersNativeCacheUntilInitialization(t *testing.T) {
	c, f := finalizationDeletionSelection(t)
	f.session.cache.native = nil
	selected, err := composeSSOProviderDeletionFinalization(c, f)
	if err != nil || selected == nil {
		t.Fatal("composition required transport before Initialize can publish it", err)
	}
	f.ssoProviderDeletionFinalization = selected
	state := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{"tenant-a": {}}, features: f}
	handle, err := (FeatureSet{state: state}).SSOProviderDeletionFinalization()
	if err != nil {
		t.Fatal("selected pre-initialization port was unavailable", err)
	}
	f.ready = true
	r := SSOProviderDeletionSessionScope{Authentication: organization.Authentication{TenantID: "tenant-a"}, Network: netip.MustParseAddr("127.0.0.1")}
	out, err := handle.Settle(t.Context(), r, 3, "")
	if !errors.As(err, new(identity.UnavailableError)) || !reflect.ValueOf(out).IsZero() || state.active != 0 {
		t.Fatal("runtime finalization accepted an unpublished native cache or retained its lease", err)
	}
}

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
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func oidcCredentialDeletionSelection(t *testing.T) (*SSOProviderDeletionOIDCCredentialConfiguration, *ssoProviderDeletionState) {
	t.Helper()
	_, scope := providerDeletionSelectionConfiguration()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(11, [32]byte{0x71, 0x93})
	if err != nil {
		t.Fatal(err)
	}
	return &SSOProviderDeletionOIDCCredentialConfiguration{
		RetirementPolicy: scope.Deletion.Authorization, AcknowledgementPolicy: scope.Deletion.Authorization,
		Signing: ssopg.ProviderDeletionSSOAcknowledgementConfig{CurrentKeyVersion: 11, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{11: key}},
	}, &ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(scope)}
}

func TestSSOProviderDeletionOIDCCredentialSelectionRetainsAuthority(t *testing.T) {
	if got, err := composeSSOProviderDeletionOIDCCredential(nil, nil); got != nil || err != nil {
		t.Fatal("omission acquired authority", err)
	}
	c, owner := oidcCredentialDeletionSelection(t)
	selected, err := composeSSOProviderDeletionOIDCCredential(c, owner)
	if err != nil || selected == nil || selected.owner != owner {
		t.Fatal("lost original deletion owner", err)
	}
	key := c.Signing.Keys[11]
	delete(c.Signing.Keys, 11)
	if selected.config.Signing.Keys[11] != key {
		t.Fatal("caller changed retained proof keys")
	}
	for _, missing := range []string{"owner", "retirement-policy", "ack-policy", "typed-nil", "version", "key", "old-key", "old-version", "too-many-keys"} {
		t.Run(missing, func(t *testing.T) {
			c, owner := oidcCredentialDeletionSelection(t)
			switch missing {
			case "owner":
				owner = nil
			case "retirement-policy":
				c.RetirementPolicy = nil
			case "ack-policy":
				c.AcknowledgementPolicy = nil
			case "typed-nil":
				c.RetirementPolicy = (*selectionOnlyProviderDeleteAuthorization)(nil)
			case "version":
				c.Signing.CurrentKeyVersion = 0
			case "key":
				delete(c.Signing.Keys, 11)
			case "old-key":
				c.Signing.Keys[10] = identity.LifecycleAcknowledgementEvidenceKey{}
			case "old-version":
				c.Signing.Keys[0] = c.Signing.Keys[11]
			case "too-many-keys":
				for v := uint32(1); v <= 65; v++ {
					key, err := identity.NewLifecycleAcknowledgementEvidenceKey(v, [32]byte{0x71})
					if err != nil {
						t.Fatal(err)
					}
					c.Signing.Keys[v] = key
				}
			}
			if got, err := composeSSOProviderDeletionOIDCCredential(c, owner); got != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("incomplete selection acquired authority", err)
			}
		})
	}
}

func TestSSOProviderDeletionOIDCCredentialEnforcesLifetimeAndTenant(t *testing.T) {
	c, owner := oidcCredentialDeletionSelection(t)
	selected, err := composeSSOProviderDeletionOIDCCredential(c, owner)
	if err != nil {
		t.Fatal(err)
	}
	state := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{"tenant-a": {}, "other-known": {}},
		features: &featureState{composed: true, timeout: time.Second, ssoProviderDeletion: owner, ssoProviderDeletionOIDCCredential: selected}}
	handle, err := (FeatureSet{state: state}).SSOProviderDeletionOIDCCredential()
	if err != nil {
		t.Fatal(err)
	}
	scope := SSOProviderDeletionOIDCCredentialScope{Authentication: organization.Authentication{TenantID: "tenant-a"}, Network: netip.MustParseAddr("127.0.0.1")}
	deny := func(ctx context.Context, r SSOProviderDeletionOIDCCredentialScope, want error, unavailable bool) {
		t.Helper()
		for name, op := range map[string]func() (any, error){
			"retire":      func() (any, error) { return handle.Retire(ctx, r, "", "") },
			"acknowledge": func() (any, error) { return handle.Acknowledge(ctx, r, "", "", "") },
		} {
			out, err := op()
			matches := errors.Is(err, want)
			if unavailable {
				matches = errors.As(err, new(identity.UnavailableError))
			}
			if !matches || !reflect.ValueOf(out).IsZero() || state.active != 0 {
				t.Fatalf("%s disclosed proof or retained admission: %v", name, err)
			}
		}
	}
	deny(t.Context(), scope, nil, true)
	state.features.ready = true
	deny(t.Context(), scope, sso.ErrInvalidInput, false)
	foreign := scope
	foreign.Authentication.TenantID = "other-known"
	deny(t.Context(), foreign, sso.ErrForbidden, false)
	foreign.Authentication.TenantID = "unknown"
	deny(t.Context(), foreign, nil, true)
	foreign = scope
	foreign.Network = netip.Addr{}
	deny(t.Context(), foreign, sso.ErrForbidden, false)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	deny(canceled, scope, context.Canceled, false)
	state.features.ssoProviderDeletion = &ssoProviderDeletionState{}
	deny(t.Context(), scope, nil, true)
	state.features.ssoProviderDeletion = owner
	state.closed = true
	deny(t.Context(), scope, nil, true)
	if _, err := (FeatureSet{state: state}).SSOProviderDeletionOIDCCredential(); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("closed graph exposed handle", err)
	}
}

func TestSSOProviderDeletionOIDCCredentialUnavailableAndRedacted(t *testing.T) {
	if _, err := (FeatureSet{}).SSOProviderDeletionOIDCCredential(); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal(err)
	}
	var service *SSOProviderDeletionOIDCCredentialService
	if out, err := service.Retire(t.Context(), SSOProviderDeletionOIDCCredentialScope{}, "", ""); !errors.As(err, new(identity.UnavailableError)) || !reflect.ValueOf(out).IsZero() {
		t.Fatal("missing handle fabricated retirement", err)
	}
	if out, err := service.Acknowledge(t.Context(), SSOProviderDeletionOIDCCredentialScope{}, "", "", ""); !errors.As(err, new(identity.UnavailableError)) || !reflect.ValueOf(out).IsZero() {
		t.Fatal("missing handle fabricated proof", err)
	}
	for _, value := range []any{SSOProviderDeletionOIDCCredentialConfiguration{}, SSOProviderDeletionOIDCCredentialScope{ProviderID: "private-provider"}, &SSOProviderDeletionOIDCCredentialService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("JSON disclosed custody", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("text disclosed custody", err)
		}
		if text := fmt.Sprintf("%#v", value); !strings.Contains(text, "(redacted)") || strings.Contains(text, "private-") {
			t.Fatal("format disclosed custody")
		}
	}
}

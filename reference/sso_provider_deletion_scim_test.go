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

func TestSSOProviderDeletionSCIMUnavailableHandleHasNoProgress(t *testing.T) {
	if state, err := composeSSOProviderDeletionSCIM(nil, nil); state != nil || err != nil {
		t.Fatal("omitted selection acquired authority", err)
	}
	if state, err := composeSSOProviderDeletionSCIM(&SSOProviderDeletionSCIMConfiguration{}, nil); state != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("incomplete selection acquired authority", err)
	}
	if handle, err := (FeatureSet{}).SSOProviderDeletionSCIM(); handle != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("absent graph exposed native authority", err)
	}
	var h *SSOProviderDeletionSCIMService
	if out, err := h.Settle(t.Context(), SSOProviderDeletionSCIMScope{}, ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 1}); !errors.As(err, new(identity.UnavailableError)) || !reflect.ValueOf(out).IsZero() {
		t.Fatal("absent handle fabricated progress", err)
	}
	if out, err := h.RetireConnection(t.Context(), SSOProviderDeletionSCIMScope{}, "", 1, ""); !errors.As(err, new(identity.UnavailableError)) || !reflect.ValueOf(out).IsZero() {
		t.Fatal("absent handle fabricated retirement", err)
	}
}

func TestSSOProviderDeletionSCIMHandleRetainsGraphLifetimeAndTenant(t *testing.T) {
	_, c := providerDeletionSelectionConfiguration()
	owner := &ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(c)}
	state := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{"tenant-a": {}, "foreign-known": {}},
		features: &featureState{composed: true, timeout: time.Second, ssoProviderDeletion: owner,
			ssoProviderDeletionSCIM: &ssoProviderDeletionSCIMState{owner: owner, config: SSOProviderDeletionSCIMConfiguration{Authorization: c.Deletion.Authorization}}}}
	h, err := (FeatureSet{state: state}).SSOProviderDeletionSCIM()
	if err != nil {
		t.Fatal(err)
	}
	r := SSOProviderDeletionSCIMScope{Authentication: organization.Authentication{TenantID: "tenant-a"}, Network: netip.MustParseAddr("127.0.0.1")}
	assertUnavailable := func() {
		t.Helper()
		if out, err := h.Settle(t.Context(), r, ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 1}); !errors.As(err, new(identity.UnavailableError)) || !reflect.ValueOf(out).IsZero() || state.active != 0 {
			t.Fatal("unavailable graph admitted work", err)
		}
	}
	assertUnavailable()
	state.features.ready = true
	foreign := r
	foreign.Authentication.TenantID = "foreign-known"
	if out, err := h.Settle(t.Context(), foreign, ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 1}); !errors.Is(err, sso.ErrForbidden) || !reflect.ValueOf(out).IsZero() || state.active != 0 {
		t.Fatal("another configured tenant acquired authority", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := h.Settle(cancelled, r, ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 1}); !errors.Is(err, context.Canceled) || !reflect.ValueOf(out).IsZero() || state.active != 0 {
		t.Fatal("cancelled call retained graph admission", err)
	}
	state.closed = true
	assertUnavailable()
}

func TestSSOProviderDeletionSCIMRedactsPrivateCustody(t *testing.T) {
	for _, value := range []any{SSOProviderDeletionSCIMConfiguration{}, SSOProviderDeletionSCIMScope{Authentication: organization.Authentication{TenantID: "private-tenant"}, ProviderID: "private-provider"}, &SSOProviderDeletionSCIMService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("JSON disclosed private custody", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("text disclosed private custody", err)
		}
		if text := fmt.Sprintf("%#v", value); !strings.Contains(text, "(redacted)") || strings.Contains(text, "private-") {
			t.Fatal("formatting disclosed private custody")
		}
	}
}

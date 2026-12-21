package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAPIKeyOrganizationSourceRetainsGraphGuards(t *testing.T) {
	var absent *APIKeyService
	var unavailable identity.UnavailableError
	if _, err := absent.ObserveOrganizationSourceAuthority(t.Context(), apikey.OrganizationSourceAuthorityBinding{}); !errors.As(err, &unavailable) {
		t.Fatal("nil graph reached native organization source", err)
	}
	if err := absent.RequireOrganizationSourceAuthority(t.Context(), kernel.Work{}, nil, apikey.OrganizationSourceAuthorityObservation{}); !errors.As(err, &unavailable) {
		t.Fatal("nil graph reached native source fence", err)
	}
	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	drained := make(chan struct{})
	close(drained)
	state := &storeState{durable: true, lifetime: lifetime, cancel: cancel, drained: drained, tenants: map[string]*tenantRecovery{"tenant": {}}, features: &featureState{composed: true, ready: true, timeout: time.Second, apiKey: &apiKeyState{}}}
	handle, err := (FeatureSet{state: state}).APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant", Kind: apikey.OwnerOrganization, OrganizationID: "org", Version: 1})
	binding := apikey.OrganizationSourceAuthorityBinding{Owner: owner}
	if _, err := handle.ObserveOrganizationSourceAuthority(t.Context(), binding); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("unselected organization profile reached native source", err)
	}
	if err := (StoreSet{state: state}).Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := handle.ObserveOrganizationSourceAuthority(t.Context(), binding); !errors.As(err, &unavailable) {
		t.Fatal("closed graph reached native source", err)
	}
	if err := handle.RequireOrganizationSourceAuthority(t.Context(), kernel.Work{}, nil, apikey.OrganizationSourceAuthorityObservation{Binding: binding}); !errors.As(err, &unavailable) {
		t.Fatal("closed graph reached native fence", err)
	}
}

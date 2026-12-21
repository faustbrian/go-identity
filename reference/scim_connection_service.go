package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

// ManagedSCIMConnectionCookieBinding borrows one actual browser request's cookie
// authentication, stored synchronizer and original retry key. It does not choose
// a native owner or confer permission. HTTP origin and rate admission remain
// with the existing transport; this Go factory does not enable a route.
type ManagedSCIMConnectionCookieBinding struct {
	Authentication organization.Authentication
	CSRFToken      session.CSRFToken
	IdempotencyKey identity.IdempotencyKey
}

func (ManagedSCIMConnectionCookieBinding) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.ManagedSCIMConnectionCookieBinding(redacted)")
}

func (ManagedSCIMConnectionCookieBinding) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "reference_scim_connection_service"}
}

func (b ManagedSCIMConnectionCookieBinding) MarshalText() ([]byte, error) { return b.MarshalJSON() }

// ManagedSCIMConnectionService explicitly borrows the selected managed Create
// owner's closed lifecycle for one actual administrator request. It performs no
// IO and grants no cached authority. Construct a new handle for each retry;
// do not retain credentials past that request. Each call joins graph startup,
// cancellation and Close. Reconciliation remains unselected on this handle.
// Existing native owners retain command preparation, audit and retry custody.
func (f FeatureSet) ManagedSCIMConnectionService(auth organization.Authentication) (scim.ConnectionService, error) {
	return f.managedSCIMConnectionService(auth, nil)
}

// ManagedSCIMConnectionServiceWithCookieReconciliation separately borrows the
// graph's selected reconciliation owner and its exact native service, never
// substituting a caller-supplied owner or bearer authority for the cookie. The
// original selected dry-run/withdrawal profile remains unchanged. This handle
// has the same request-only lifetime and graph guards as the bearer factory.
func (f FeatureSet) ManagedSCIMConnectionServiceWithCookieReconciliation(auth organization.Authentication, cookie ManagedSCIMConnectionCookieBinding) (scim.ConnectionService, error) {
	return f.managedSCIMConnectionService(auth, &cookie)
}

func (f FeatureSet) managedSCIMConnectionService(auth organization.Authentication, cookie *ManagedSCIMConnectionCookieBinding) (scim.ConnectionService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_scim_connection_service"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.tenants[string(auth.TenantID)] == nil {
		return nil, identity.UnavailableError{}
	}
	var native *scimpg.ConnectionService
	var err error
	if cookie == nil {
		selected := s.features.httpManagedSCIMCreate
		if selected == nil {
			return nil, identity.UnavailableError{}
		}
		native, err = scimpg.NewConnectionService(selected.native, auth)
	} else {
		selected := s.features.httpManagedSCIMConnectionReconcile
		if selected == nil {
			return nil, identity.UnavailableError{}
		}
		native, err = scimpg.NewConnectionServiceWithCookieReconciliation(selected.connection, auth, scimpg.ConnectionServiceCookieReconciliation{
			Owner: selected.native, Authentication: cookie.Authentication, CSRFToken: cookie.CSRFToken, IdempotencyKey: cookie.IdempotencyKey,
		})
	}
	if err != nil {
		return nil, err
	}
	return &managedSCIMConnectionService{state: s, native: native}, nil
}

type managedSCIMConnectionService struct {
	state  *storeState
	native *scimpg.ConnectionService
}

var _ scim.ConnectionService = (*managedSCIMConnectionService)(nil)

func (s *managedSCIMConnectionService) enter(ctx context.Context) (context.Context, func(), error) {
	if s == nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_scim_connection_service"}
	}
	return s.state.enterFeature(ctx, true)
}

func (s *managedSCIMConnectionService) ConnectionCreate(ctx context.Context, r scim.ConnectionCreateRequest) (scim.ConnectionCreateResult, error) {
	bounded, done, err := s.enter(ctx)
	if err != nil {
		return scim.ConnectionCreateResult{}, err
	}
	defer done()
	return s.native.ConnectionCreate(bounded, r)
}

func (s *managedSCIMConnectionService) ConnectionGet(ctx context.Context, r scim.ConnectionGetRequest) (scim.ConnectionGetResult, error) {
	bounded, done, err := s.enter(ctx)
	if err != nil {
		return scim.ConnectionGetResult{}, err
	}
	defer done()
	return s.native.ConnectionGet(bounded, r)
}

func (s *managedSCIMConnectionService) ConnectionList(ctx context.Context, r scim.ConnectionListRequest) (scim.ConnectionListResult, error) {
	bounded, done, err := s.enter(ctx)
	if err != nil {
		return scim.ConnectionListResult{}, err
	}
	defer done()
	return s.native.ConnectionList(bounded, r)
}

func (s *managedSCIMConnectionService) ConnectionUpdate(ctx context.Context, r scim.ConnectionUpdateRequest) (scim.ConnectionUpdateResult, error) {
	bounded, done, err := s.enter(ctx)
	if err != nil {
		return scim.ConnectionUpdateResult{}, err
	}
	defer done()
	return s.native.ConnectionUpdate(bounded, r)
}

func (s *managedSCIMConnectionService) ConnectionRotate(ctx context.Context, r scim.ConnectionRotateRequest) (scim.ConnectionRotateResult, error) {
	bounded, done, err := s.enter(ctx)
	if err != nil {
		return scim.ConnectionRotateResult{}, err
	}
	defer done()
	return s.native.ConnectionRotate(bounded, r)
}

func (s *managedSCIMConnectionService) ConnectionTokenRevoke(ctx context.Context, r scim.ConnectionTokenRevokeRequest) (scim.ConnectionTokenRevokeResult, error) {
	bounded, done, err := s.enter(ctx)
	if err != nil {
		return scim.ConnectionTokenRevokeResult{}, err
	}
	defer done()
	return s.native.ConnectionTokenRevoke(bounded, r)
}

func (s *managedSCIMConnectionService) ConnectionDelete(ctx context.Context, r scim.ConnectionDeleteRequest) (scim.ConnectionDeleteResult, error) {
	bounded, done, err := s.enter(ctx)
	if err != nil {
		return scim.ConnectionDeleteResult{}, err
	}
	defer done()
	return s.native.ConnectionDelete(bounded, r)
}

func (s *managedSCIMConnectionService) ConnectionReconcile(ctx context.Context, r scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error) {
	bounded, done, err := s.enter(ctx)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	defer done()
	return s.native.ConnectionReconcile(bounded, r)
}

func (managedSCIMConnectionService) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.ManagedSCIMConnectionService(redacted)")
}

func (managedSCIMConnectionService) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "reference_scim_connection_service"}
}

func (s managedSCIMConnectionService) MarshalText() ([]byte, error) { return s.MarshalJSON() }

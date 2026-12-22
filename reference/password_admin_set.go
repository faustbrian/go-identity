package reference

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
)

// AdminPasswordSetService borrows only the selected real native keyed owner.
// It exposes no pool, key, proof source, actor override or policy bypass. Each
// call retains initialization, tenant, cancellation and graph shutdown bounds.
type AdminPasswordSetService struct{ state *storeState }

var _ password.KeyedAdminPasswordSetService = (*AdminPasswordSetService)(nil)

// AdminPasswordSet returns the explicit native selection without IO or HTTP
// mounting. Obtaining the handle authenticates nobody and initializes nothing.
func (f FeatureSet) AdminPasswordSet() (*AdminPasswordSetService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_admin_password_set"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.adminPasswordSet == nil || s.features.adminPasswordSet.keyed == nil {
		return nil, identity.UnavailableError{}
	}
	return &AdminPasswordSetService{state: s}, nil
}

func (f *AdminPasswordSetService) enter(ctx context.Context, tenant identity.TenantID) (context.Context, *adminPasswordSetState, func(), error) {
	if f == nil || f.state == nil {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_admin_password_set"}
	}
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	owner := f.state.features.adminPasswordSet
	if owner == nil || owner.keyed == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return w, owner, done, nil
}

// Set preserves the original native key, current actor/target checks and atomic
// password/session/audit outcome. No caller-owned secret is retained or destroyed.
func (f *AdminPasswordSetService) Set(ctx context.Context, r password.KeyedAdminPasswordSetRequest) (password.AdminPasswordSetResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return password.AdminPasswordSetResult{}, err
	}
	defer done()
	return owner.keyed.Set(w, r)
}

// SetWithAdmission preserves one synchronous administrative quota admission
// after native authentication/target authorization on every original-key call.
func (f *AdminPasswordSetService) SetWithAdmission(ctx context.Context, r password.KeyedAdminPasswordSetRequest, admit func(context.Context, identity.UserID) error) (password.AdminPasswordSetResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return password.AdminPasswordSetResult{}, err
	}
	defer done()
	return owner.keyed.SetWithAdmission(w, r, admit)
}

// Recover returns only the original command's metadata under current native
// query policy; it cannot change a password, issue authority or replay work.
func (f *AdminPasswordSetService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (password.AdminPasswordSetResult, error) {
	w, owner, done, err := f.enter(ctx, q.TenantID)
	if err != nil {
		return password.AdminPasswordSetResult{}, err
	}
	defer done()
	return owner.keyed.Recover(w, q, caller)
}

func (s *Server) adminPasswordSetFeature(network identityhttp.NetworkConfig, f FeatureSet) (*identityhttp.Feature, error) {
	state := s.state.features.adminPasswordSet
	if state == nil || state.http == nil {
		return nil, nil
	}
	owner, err := f.AdminPasswordSet()
	if err != nil {
		return nil, err
	}
	feature, err := passwordhttp.NewAdminPasswordSetFeature(passwordhttp.AdminPasswordSetConfig{Network: network, Sessions: state.sessions, Service: owner, Rate: state.http.admin, Cookie: state.cookie, TrustedOrigins: []identityhttp.Origin{state.http.origin}, PolicyRevision: authorization.Revision(state.revision), Now: state.now.Now, MaximumDuration: state.http.maximum})
	if err != nil {
		return nil, err
	}
	ops := feature.Operations()
	for i := range ops {
		ops[i].Handler = s.guardAdminPasswordSetLifetime(ops[i].Handler)
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/password", Operations: ops})
	return &feature, err
}

func (s *Server) guardAdminPasswordSetLifetime(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, done, err := s.state.enterFeature(r.Context(), true)
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(passwordhttp.AdminPasswordSetResponse{CommitOutcome: "none", Error: "unavailable"})
			return
		}
		defer done()
		next.ServeHTTP(w, r.Clone(ctx))
	})
}

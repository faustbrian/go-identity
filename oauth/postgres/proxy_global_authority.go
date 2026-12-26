package postgres

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// ProxyProductionAuthority reads the configured production primary without a
// cache, HTTP forwarding or authority mutation. The application owns the pool
// and must configure primary endpoints only, never replicas. Keep this pool
// separate from preview transaction work. Zero is invalid.
type ProxyProductionAuthority struct {
	pool       *database.Pool
	directory  *kernel.Repository
	tenant     identity.TenantID
	deployment string
	authority  string
	duration   time.Duration
}

// NewProxyProductionAuthority freezes one production deployment, tenant and
// directory authority. Each observation is bounded to at most five seconds;
// no earlier observation can be reused or have its age reset at preview.
func NewProxyProductionAuthority(pool *database.Pool, tenant identity.TenantID, deployment, authority string, maximumDuration time.Duration) (*ProxyProductionAuthority, error) {
	if !rpDirectoryID(string(tenant)) || !rpProviderID(deployment) || !rpDirectoryID(authority) || maximumDuration < time.Millisecond || maximumDuration > 5*time.Second {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_production_authority"}
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: maximumDuration})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_production_authority"}
	}
	return &ProxyProductionAuthority{pool: pool, directory: directory, tenant: tenant, deployment: deployment, authority: authority, duration: maximumDuration}, nil
}

func (*ProxyProductionAuthority) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.ProxyProductionAuthority(redacted)"))
}

// Matches compares immutable trusted registration metadata without reading
// authority or granting use of a binding. Nil and zero readers never match.
func (a *ProxyProductionAuthority) Matches(tenant identity.TenantID, deployment, authority string) bool {
	return a != nil && a.directory != nil && a.tenant == tenant && a.deployment == deployment && a.authority == authority
}

func (a *ProxyProductionAuthority) require(ctx context.Context, b oauth.ProxyOIDCEvidenceBinding) error {
	if a == nil {
		if b.ProductionGlobalAuthority == "" && b.ProductionGlobalVersion == 0 {
			return nil
		}
		return identity.ForbiddenError{}
	}
	if a.directory == nil || ctx == nil || b.TenantID != a.tenant || b.ProductionDeployment != a.deployment ||
		b.ProductionGlobalAuthority != a.authority || b.ProductionGlobalVersion == 0 {
		return identity.ForbiddenError{}
	}
	work, stop := context.WithTimeout(ctx, a.duration)
	defer stop()
	current, err := a.directory.GetDirectoryAuthority(work, kernel.DirectoryAuthorityQuery{TenantID: a.tenant, GlobalAuthorityID: a.authority})
	if err != nil || identity.CallerCause(work) != nil {
		return identity.UnavailableError{}
	}
	if !current.Enabled || current.GlobalVersion != b.ProductionGlobalVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

func (s *ProxyPreviewService) requireAuthorities(ctx context.Context, b oauth.ProxyOIDCEvidenceBinding) error {
	if err := requireProxyProviderAuthority(ctx, s.authority, b); err != nil {
		return err
	}
	return s.config.ProductionAuthority.require(ctx, b)
}

func (p *proxyPreviewCallbackInput) requireAuthorities(ctx context.Context) error {
	if err := requireProxyProviderAuthority(ctx, p.authority, p.binding.Evidence); err != nil {
		return err
	}
	return p.productionAuthority.require(ctx, p.binding.Evidence)
}

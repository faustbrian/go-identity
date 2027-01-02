package postgres

import (
	"context"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// versionedRecoveryScope is the security refusal every versioned risk authority
// applies before reading retained recovery evidence: a live context, the
// kernel's own feature scope, this authority's binding, its exact registration,
// and one forward step from a usable, non-saturated version. Anything else is
// not this authority's original command and must stay unknown.
func versionedRecoveryScope(ctx context.Context, scopeErr error, bound func() bool, reg, want kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	return ctx != nil && scopeErr == nil && bound() && reg == want &&
		life.BeforeVersion != 0 && life.BeforeVersion != ^uint64(0) && life.AfterVersion == life.BeforeVersion+1
}

// revisionRecoveryScope is the same refusal for an authority whose original
// command moved one exact revision, before, to before+1.
func revisionRecoveryScope(ctx context.Context, scopeErr error, bound func() bool, reg, want kernel.FeatureRegistration, life kernel.LifecyclePlan, before uint64) bool {
	return ctx != nil && scopeErr == nil && bound() && reg == want &&
		life.BeforeVersion == before && life.AfterVersion == before+1
}

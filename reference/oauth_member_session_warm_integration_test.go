//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
)

// This sibling reuses the real original-session, consent, issuer and membership
// fixture. Each verifier owns a separate selected service graph and cache. No
// invalidation is delivered to either graph; their original native evidence
// deadlines, not a notification or a test-shortened clock, must end admission.
func TestReferencePostgresOAuthMemberSessionIndependentWarmValidity(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organization: true, oauthMembershipSessionAccess: true, postgresBaseline: true,
		oauthMemberSessionWarm: &referenceOAuthMemberSessionWarmWitness{},
	})
}

type referenceOAuthMemberSessionWarmWitness struct {
	owners    []reference.OAuthMembershipSessionAccess
	originals []oauth.HumanMembershipResourcePrincipal
	request   oauth.ResourceVerifyRequest
}

func (w *referenceOAuthMemberSessionWarmWitness) prime(t *testing.T, ctx context.Context,
	compose func(reference.OAuthMembershipSessionAccessConfiguration) (reference.StoreSet, reference.FeatureSet),
	selection reference.OAuthMembershipSessionAccessConfiguration, request oauth.ResourceVerifyRequest,
	first reference.OAuthMembershipSessionAccess, original oauth.HumanMembershipResourcePrincipal, credentialExpiry time.Time,
) {
	t.Helper()
	if w == nil || len(w.owners) != 0 || request.Scope == "" {
		t.Fatal("independent warm verification requires one original fixture invocation")
	}
	_, secondFeatures := compose(selection)
	if err := secondFeatures.Initialize(ctx); err != nil {
		t.Fatal("initialize the second independently selected real member graph", err)
	}
	second, err := secondFeatures.OAuthMembershipSessionAccess()
	if err != nil {
		t.Fatal("obtain the second native member verifier", err)
	}
	secondOriginal, err := second.Verify(ctx, request)
	if err != nil {
		t.Fatal("warm the second graph from current native session and membership", err)
	}
	w.owners = []reference.OAuthMembershipSessionAccess{first, second}
	w.originals = []oauth.HumanMembershipResourcePrincipal{original, secondOriginal}
	w.request = request
	for _, principal := range w.originals {
		evidence := principal.MembershipEvidence()
		if principal.Subject() != original.Subject() || principal.TenantID() != original.TenantID() ||
			principal.OrganizationID() != original.OrganizationID() || principal.Resource() != original.Resource() ||
			principal.RequireScope(request.Scope) != nil || !time.Now().Before(principal.ValidUntil()) ||
			!principal.ValidUntil().Before(credentialExpiry) || evidence.ReadStartedAt.IsZero() ||
			evidence.ValidUntil.After(evidence.ReadStartedAt.Add(20*time.Second)) || principal.ValidUntil().After(evidence.ValidUntil) {
			t.Fatal("independent graph changed the original human/member identity or native bounded validity")
		}
	}
}

func (w *referenceOAuthMemberSessionWarmWitness) afterRemoval(t *testing.T, ctx context.Context) {
	t.Helper()
	if w == nil || len(w.owners) != 2 || len(w.originals) != 2 {
		t.Fatal("both independent graphs must be warm before legitimate membership removal")
	}
	for range 3 {
		for i, owner := range w.owners {
			original := w.originals[i]
			warm, err := owner.Verify(ctx, w.request)
			if err != nil || warm.MembershipEvidence() != original.MembershipEvidence() ||
				warm.ValidUntil() != original.ValidUntil() || warm.Subject() != original.Subject() ||
				warm.TenantID() != original.TenantID() || warm.OrganizationID() != original.OrganizationID() ||
				warm.Resource() != original.Resource() || warm.RequireScope(w.request.Scope) != nil {
				t.Fatal("an independently warm graph renewed or changed its original membership evidence")
			}
		}
	}
}

func (w *referenceOAuthMemberSessionWarmWitness) afterOriginalCutoff(t *testing.T, ctx context.Context) {
	t.Helper()
	if w == nil || len(w.owners) != 2 || len(w.originals) != 2 {
		t.Fatal("original cutoff requires the two genuinely warmed service graphs")
	}
	latest := w.originals[0].ValidUntil()
	if w.originals[1].ValidUntil().After(latest) {
		latest = w.originals[1].ValidUntil()
	}
	// Independent native reads need not share an instant. Wait for the later
	// retained deadline rather than treating the first graph's expiry as both.
	if wait := time.Until(latest); wait > 0 {
		if wait > 20*time.Second {
			t.Fatal("native member evidence exceeded its original twenty-second maximum")
		}
		timer := time.NewTimer(wait + time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	for i, owner := range w.owners {
		if w.originals[i].RequireScope(w.request.Scope) == nil {
			t.Fatal("a copied principal survived its own original membership cutoff")
		}
		current, err := owner.Verify(ctx, w.request)
		if err == nil || current.RequireScope(w.request.Scope) == nil {
			t.Fatal("an independently warm graph admitted the removed member after its original cutoff")
		}
	}
}

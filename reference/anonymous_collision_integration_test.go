//go:build integration

package reference_test

import (
	"context"
	"testing"

	"github.com/faustbrian/go-identity/anonymous"
	database "github.com/faustbrian/go-postgres"
)

func TestReferencePostgresAnonymousCollisionPreservationHTTP(t *testing.T) {
	proveReferenceAnonymousHTTPSelected(t, true, false, false, nil,
		anonymous.Conflict{Field: "profile.display_name", Disposition: anonymous.KeepTarget},
		anonymous.Conflict{Field: "identifier.username", Disposition: anonymous.KeepTarget},
		anonymous.Conflict{Field: "identifier.email", Disposition: anonymous.KeepTarget},
		anonymous.Conflict{Field: "identifier.phone", Disposition: anonymous.KeepTarget},
	)
}

func anonymousUpgradeTargetSnapshot(t *testing.T, ctx context.Context, pool *database.Pool, targetID string) string {
	t.Helper()
	var snapshot string
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'user',to_jsonb(u),
 'profile',(SELECT to_jsonb(p) FROM identity.user_profiles p WHERE p.tenant_id=u.tenant_id AND p.user_id=u.user_id),
 'identifiers',(SELECT jsonb_agg(to_jsonb(i) ORDER BY i.identifier_id) FROM identity.identifiers i WHERE i.tenant_id=u.tenant_id AND i.user_id=u.user_id),
 'credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.credential_id) FROM identity.credential_references c WHERE c.tenant_id=u.tenant_id AND c.user_id=u.user_id)
)::text FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2`, otpTenant, targetID).Scan(&snapshot); err != nil {
		t.Fatal("permanent identity collision snapshot", err)
	}
	return snapshot
}

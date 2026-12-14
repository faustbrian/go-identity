//go:build integration

package impersonationpostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

func TestImpersonationReasonRetentionHeldVersusEligiblePostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, cfg, _, _ := newM24ServiceFixture(t, ctx, pool)
	for _, migration := range m24Must((ReasonRetentionMigrationSource{}).Load(ctx))[1:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version,legal_hold)
 VALUES('m24-tenant','held-target','active',1,true)`)
	cfg.ReasonRetentionPeriod = time.Hour
	cfg.ReasonRetentionPolicyVersion = 1
	service := m24Must(NewService(pool, cfg))
	for index, target := range []identity.UserID{"target-user", "held-target"} {
		g := storageTestGrant(uint64(index + 1))
		g.tenant, g.requester, g.target = "m24-tenant", "request-admin", target
		request := m24Must(impersonation.NewRequest(impersonation.RequestInput{
			Tenant: g.tenant, Actor: m24Must(impersonation.NewActor(g.tenant, g.requester)),
			Target: m24Must(impersonation.NewTarget(g.tenant, target, 1)),
			Scope:  m24Must(impersonation.NewScope([]string{"profile.read"})),
			Reason: m24Must(impersonation.NewReason("private expired request")), Duration: time.Minute, Policy: cfg.Policy,
		}))
		g.digest = request.Digest()
		g.payload = m24Must(sealRequest(ctx, cfg.Envelopes, cfg.EnvelopeKey, g.id,
			originalRequest{request: request, requesterAuthorityVersion: 1, requesterUserVersion: 1}))
		m24Exec(t, ctx, pool, grantInsertSQL, grantInsertArgs(g)...)
		args := revocationTestArgs(g, 1)
		args[3] = "approve-admin"
		m24Exec(t, ctx, pool, revocationTestInsertSQL, args...)
	}
	page, err := service.EraseExpiredReasons(ctx, "m24-tenant", "", 100)
	if err != nil {
		t.Fatal("bounded erasure failed", err)
	}
	var eligibleBytes, heldBytes int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT octet_length(encrypted_payload) FROM identity_impersonation.grants WHERE tenant_id='m24-tenant' AND target_id='target-user'),
 (SELECT octet_length(encrypted_payload) FROM identity_impersonation.grants WHERE tenant_id='m24-tenant' AND target_id='held-target')`).Scan(&eligibleBytes, &heldBytes); err != nil {
		t.Fatal(err)
	}
	if eligibleBytes != 0 || heldBytes == 0 || page.Scanned != 2 || page.Erased != 1 {
		t.Fatal("eligible terminal reason was not erased independently of held reason", eligibleBytes, heldBytes, page)
	}
}

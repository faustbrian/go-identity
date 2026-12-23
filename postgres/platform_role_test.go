package postgres

import (
	"testing"
)

func TestPlatformRoleKeyIsAuditSafeAndScoped(t *testing.T) {
	key := platformRoleKey("deployment-a", "billing.reader")
	if !auditSafeID(key) || len(key) != 22 {
		t.Fatal("role key is not an audit-safe subject ID", key)
	}
	if platformRoleKey("deployment-a", "billing.reader") != key || platformRoleKey("deployment-b", "billing.reader") == key || platformRoleKey("deployment-a", "billing.writer") == key {
		t.Fatal("role key is not a function of the deployment and role ID")
	}
}

func TestPlatformSubjectsCoverEveryCatalogAction(t *testing.T) {
	for action, subject := range map[string]string{
		platformStatementCreateAction: platformStatementRecord,
		platformStatementUpdateAction: platformStatementRecord,
		platformRoleCreateAction:      platformRoleRecord,
		platformRoleUpdateAction:      platformRoleRecord,
	} {
		if platformSubject(action) != subject || !platformCatalogOperation(action) || !auditName(subject) {
			t.Fatal("platform action subject", action)
		}
	}
	if platformCatalogOperation(adminUserRoleSetAction) || platformSubject("identity.platform.role.delete") != "" {
		t.Fatal("non-catalog operation treated as a platform catalog command")
	}
}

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
	if platformSubject(platformRoleDeleteAction) != platformRoleRecord || platformSubject(platformStatementDeleteAction) != platformStatementRecord {
		t.Fatal("delete actions lack their subjects")
	}
	if platformCatalogOperation(adminUserRoleSetAction) || platformSubject("identity.platform.unknown") != "" || platformSubject(platformBootstrapAction) != platformBootstrapRecord {
		t.Fatal("non-catalog operation treated as a platform catalog command")
	}
}

func TestPlatformRoleAuditNamesTheRole(t *testing.T) {
	item := &platformRoleItem{statements: nil}
	attributes := item.audit(&platformPhase{record: "billing.reader"})
	if attributes["platform.role.id"] != "billing.reader" || attributes["platform.role.statement_count"] != "0" {
		t.Fatal("role audit attributes", attributes)
	}
}

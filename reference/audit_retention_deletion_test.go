package reference

import (
	"strings"
	"testing"
)

func TestAuditRetentionDeletionSelectionRequiresTheRetentionRole(t *testing.T) {
	for name, role := range map[string]string{"absent": "", "over the PostgreSQL limit": strings.Repeat("r", 64)} {
		c := StoreConfiguration{AuditRetentionDeletion: &AuditRetentionDeletionConfiguration{Reasons: []string{"retention_alignment"}, RetentionRole: role}}
		if err := validateAuditRetentionDeletionSelection(c); err == nil {
			t.Fatalf("%s retention role was accepted", name)
		}
	}
	c := StoreConfiguration{AuditRetentionDeletion: &AuditRetentionDeletionConfiguration{Reasons: []string{"retention_alignment"}, RetentionRole: "audit_retention"}}
	if err := validateAuditRetentionDeletionSelection(c); err != nil {
		t.Fatal(err)
	}
}

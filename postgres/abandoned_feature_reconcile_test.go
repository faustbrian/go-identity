package postgres

import (
	"strings"
	"testing"
)

func TestSelectAbandonedFeatureCommandsUsesALiteralPurpose(t *testing.T) {
	query, ok := selectAbandonedFeatureCommandsSQL("identity.otp.password-reset")
	if !ok || !strings.Contains(query, "WHERE purpose='identity.otp.password-reset' AND state='pending'") || strings.Contains(query, "$4") {
		t.Fatal("the selection must name its purpose as a literal", query)
	}
	for _, bad := range []string{"", "identity'; DROP", "Identity.Upper", strings.Repeat("a", 129)} {
		if _, ok := selectAbandonedFeatureCommandsSQL(bad); ok {
			t.Fatal("an unsafe operation ID was accepted", bad)
		}
	}
}

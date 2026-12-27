package impersonationpostgres

import (
	"strings"
	"testing"
)

// Each status-aware projection rewrites fragments of a default projection.
// A fragment that no longer occurs exactly once would leave a variant
// silently identical to its default, so the derivation is proved here.
func TestStatusProjectionsDeriveFromTheirDefaults(t *testing.T) {
	for _, tc := range []struct {
		name, base, derived string
		fragments           []string
	}{
		{"configurable", configurableQuorumSnapshotProjectionSQL, configurableStatusSnapshotProjectionSQL, []string{configurableRevocationFragment, stopsJoinFragment}},
		{"direct", directQuorumSnapshotProjectionSQL, directStatusSnapshotProjectionSQL, []string{directRevocationFragment, stopsJoinFragment}},
		{"inventory", mixedGrantInventorySnapshotSQL, mixedStatusInventorySnapshotSQL, []string{configurableQuorumSnapshotProjectionSQL, directQuorumSnapshotProjectionSQL}},
	} {
		for _, fragment := range tc.fragments {
			if strings.Count(tc.base, fragment) != 1 {
				t.Fatalf("%s: default projection no longer holds its rewritten fragment exactly once", tc.name)
			}
		}
		joins := strings.Count(tc.derived, statusRevocationJoinSQL)
		markers := strings.Count(tc.derived, "z.grant_id IS NOT NULL")
		want := 1
		if tc.name == "inventory" {
			want = 2
		}
		if joins != want || markers != 2*want || strings.Contains(tc.derived, configurableRevocationFragment) || strings.Contains(tc.derived, directRevocationFragment) {
			t.Fatalf("%s: status-aware projection was not derived", tc.name)
		}
	}
}

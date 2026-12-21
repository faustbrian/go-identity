//go:build integration

package postgres

// Test-only aliases keep representative plans tied to exact owner statements.
const (
	LookupUsageSQLForTest  = lookupUsageSQL
	PersistUsageSQLForTest = persistUsageSQL
	ProjectUsageSQLForTest = projectUsageSQL
)

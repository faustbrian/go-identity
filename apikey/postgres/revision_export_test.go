//go:build integration

package postgres

import "github.com/faustbrian/go-identity/apikey"

// Test-only aliases bind representative measurements to exact native SQL.
const (
	RetainedRevisionSQLForTest = retainedRevisionQuery
	MigrateRevisionSQLForTest  = migrateRevisionSQL
)

func ConfigurationDigestForTest(c apikey.Configuration) ([32]byte, error) {
	return configurationDigest(c)
}

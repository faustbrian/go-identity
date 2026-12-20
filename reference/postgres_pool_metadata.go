package reference

// PostgreSQLMetadata is the supported, validated scalar configuration metadata
// of the primary PostgreSQL pool borrowed by a Reference store graph. It does
// not report connection activity, health, or configuration of any other pool.
type PostgreSQLMetadata struct {
	// PoolOpen is the maximum size of the borrowed pool, not the current
	// number of open connections.
	PoolOpen uint64
}

// PostgreSQLMetadata returns the detached open-connection ceiling of the exact
// pool supplied at composition. A false result means no pool is available or
// its limit is outside the Reference profile's supported range. This is not a
// complete validation of pool configuration. The pinned go-postgres API does
// not expose the idle limit or connection timeout as safe scalar metadata.
// The read performs no I/O and remains available after the graph is closed.
func (s StoreSet) PostgreSQLMetadata() (PostgreSQLMetadata, bool) {
	if s.state == nil || s.state.pool == nil || s.state.pool.Raw() == nil {
		return PostgreSQLMetadata{}, false
	}
	return postgreSQLMetadataFromMaxConns(s.state.pool.Stats().MaxConns)
}

func postgreSQLMetadataFromMaxConns(maxConns int32) (PostgreSQLMetadata, bool) {
	// The Reference Configuration Manifest defines postgres.pool_open as 1..200.
	if maxConns < 1 || maxConns > 200 {
		return PostgreSQLMetadata{}, false
	}
	return PostgreSQLMetadata{PoolOpen: uint64(maxConns)}, true
}

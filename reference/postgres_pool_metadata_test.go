package reference

import (
	"encoding/json"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
)

func TestReferencePostgreSQLMetadataReportsBorrowedPoolCapacity(t *testing.T) {
	_, stores := migrationDiagnosticsFixture(t, 7*time.Second, nil)
	before := stores.state.pool.Stats()
	// The existing lazy construction fixture uses go-postgres's effective
	// default capacity of ten, while no connections have been opened.
	if before.MaxConns != 10 || before.TotalConns != 0 {
		t.Fatal("unexpected synthetic pool capacity or activity")
	}
	want := PostgreSQLMetadata{PoolOpen: 10}
	metadata, present := stores.PostgreSQLMetadata()
	if !present || metadata != want {
		t.Fatalf("PostgreSQL metadata = %+v, present = %t, want %+v", metadata, present, want)
	}
	payload, err := json.Marshal(metadata)
	if err != nil || string(payload) != `{"PoolOpen":10}` {
		t.Fatal("metadata must expose only the effective open-connection ceiling")
	}
	metadata.PoolOpen = 200
	if next, present := stores.PostgreSQLMetadata(); !present || next != want {
		t.Fatal("the caller altered borrowed pool metadata")
	}
	if after := stores.state.pool.Stats(); after != before {
		t.Fatal("configuration access used the pool")
	}
	if err := stores.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stopped, present := stores.PostgreSQLMetadata(); !present || stopped != want {
		t.Fatal("stopping the graph altered its configuration metadata")
	}
}

func TestReferencePostgreSQLMetadataRejectsAbsentPool(t *testing.T) {
	for _, stores := range []StoreSet{
		{},
		{state: &storeState{}},
		{state: &storeState{pool: &database.Pool{}}},
	} {
		if metadata, present := stores.PostgreSQLMetadata(); present || metadata != (PostgreSQLMetadata{}) {
			t.Fatal("incomplete store graph reported PostgreSQL configuration")
		}
	}
}

func TestPostgreSQLMetadataAdmitsOnlyReferencePoolBounds(t *testing.T) {
	for _, maxConns := range []int32{-1, 0, 1, 37, 200, 201} {
		metadata, present := postgreSQLMetadataFromMaxConns(maxConns)
		if maxConns >= 1 && maxConns <= 200 {
			if !present || metadata.PoolOpen != uint64(maxConns) {
				t.Fatalf("in-range pool capacity %d was not retained", maxConns)
			}
		} else if present || metadata != (PostgreSQLMetadata{}) {
			t.Fatalf("out-of-range pool capacity %d was reported as validated", maxConns)
		}
	}
}

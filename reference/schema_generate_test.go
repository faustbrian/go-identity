package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestReferenceSchemaGenerateExportsExactSelectedNativeSourceOffline(t *testing.T) {
	// No pool, connection, ledger, or started service participates in export.
	stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}}}
	request := ReferenceSchemaGenerateRequest{
		Modules:        []ModuleID{"identity/risk/postgres", "identity/postgres"},
		TargetVersions: []ModuleVersion{{Module: "identity/postgres", Version: 9}, {Module: "identity/risk/postgres", Version: 1001}},
	}
	result, err := stores.ReferenceSchemaGenerate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := stores.migrationCatalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var expected []SchemaArtifact
	for _, history := range catalog {
		for _, native := range history.history {
			owner := history.owners[native.Version()]
			if owner != "identity/postgres" && owner != "identity/risk/postgres" || owner == "identity/risk/postgres" && native.Version() > 1001 {
				continue
			}
			expected = append(expected, SchemaArtifact{
				Module: string(owner), MigrationID: strconv.FormatUint(uint64(native.Version()), 10) + "_" + native.Name(),
				SQL: native.UpSQL(), SourceDigest: migrationSourceDigest(history),
			})
		}
	}
	if len(result.Artifacts) != len(expected) || len(expected) != 11 {
		t.Fatal("export did not contain exactly the selected native prefix")
	}
	for i, artifact := range result.Artifacts {
		want := expected[i]
		if artifact.Module != want.Module || artifact.MigrationID != want.MigrationID || artifact.SQL != want.SQL || artifact.SourceDigest != want.SourceDigest || artifact.ArtifactDigest == ([32]byte{}) {
			t.Fatal("artifact changed native bytes, identity, order, or source binding")
		}
	}
}

func TestReferenceSchemaGenerateKeepsPhysicalOrderAndNativeOnlySteps(t *testing.T) {
	shared := schemaGenerationHistory(t, "", []schemaGenerationStep{
		{1, "a", "first", "SELECT 1", migrations.TransactionModeDefault},
		{2, "b", "other", "SELECT 2", migrations.TransactionModeDefault},
		{3, "a", "third", "SELECT 3", migrations.TransactionModeDefault},
	})
	nativeOnly := schemaGenerationHistory(t, "native", []schemaGenerationStep{{4, "a", "concurrent", "SELECT 4", migrations.TransactionModeNone}})
	nativeOnly.nativeOnly = true
	stores := schemaGenerationStores(shared, nativeOnly)
	result, err := stores.ReferenceSchemaGenerate(context.Background(), schemaGenerationRequest("a", 4))
	if err != nil || len(result.Artifacts) != 3 {
		t.Fatal("native-only source or selected owner was omitted")
	}
	for i, name := range []string{"1_first", "3_third", "4_concurrent"} {
		if result.Artifacts[i].MigrationID != name || result.Artifacts[i].Module != "a" {
			t.Fatal("source export reordered histories or silently added another owner")
		}
	}
	if result.Artifacts[2].SourceDigest != migrationSourceDigest(nativeOnly) {
		t.Fatal("native-only execution policy was lost from the source binding")
	}
}

func TestReferenceSchemaGenerateHasNoImplicitDefaultOrLatest(t *testing.T) {
	history := schemaGenerationHistory(t, "", []schemaGenerationStep{{1, "a", "first", "SELECT 1", 0}, {3, "a", "third", "SELECT 3", 0}})
	stores := schemaGenerationStores(history)
	for _, request := range []ReferenceSchemaGenerateRequest{
		{},
		{Modules: []ModuleID{"a"}},
		{TargetVersions: []ModuleVersion{{Module: "a", Version: 1}}},
		schemaGenerationRequest("a", 0),
		schemaGenerationRequest("a", 2),
		schemaGenerationRequest("a", 4),
		schemaGenerationRequest("unknown", 1),
		{Modules: []ModuleID{"a"}, TargetVersions: []ModuleVersion{{Module: "other", Version: 1}}},
		{Modules: []ModuleID{"a", "a"}, TargetVersions: []ModuleVersion{{Module: "a", Version: 1}}},
		{Modules: []ModuleID{"a"}, TargetVersions: []ModuleVersion{{Module: "a", Version: 1}, {Module: "a", Version: 3}}},
		schemaGenerationRequest(ModuleID(strings.Repeat("a", 129)), 1),
	} {
		result, err := stores.ReferenceSchemaGenerate(context.Background(), request)
		assertSchemaGenerationInvalid(t, result, err)
	}
	request := schemaGenerationRequest("a", 1)
	result, err := stores.ReferenceSchemaGenerate(context.Background(), request)
	if err != nil || len(result.Artifacts) != 1 || result.Artifacts[0].MigrationID != "1_first" {
		t.Fatal("explicit older version silently selected latest")
	}
	result, err = (StoreSet{}).ReferenceSchemaGenerate(context.Background(), request)
	assertSchemaGenerationInvalid(t, result, err)
}

func TestReferenceSchemaGenerateSelectionAndResultAreDefensivelyOwned(t *testing.T) {
	history := schemaGenerationHistory(t, "", []schemaGenerationStep{{1, "a", "first", "SELECT 1", 0}, {2, "b", "second", "SELECT 2", 0}})
	stores := schemaGenerationStores(history)
	request := ReferenceSchemaGenerateRequest{
		Modules: []ModuleID{"b", "a"}, TargetVersions: []ModuleVersion{{Module: "b", Version: 2}, {Module: "a", Version: 1}},
	}
	result, err := stores.ReferenceSchemaGenerate(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(request.Modules, []ModuleID{"b", "a"}) || !reflect.DeepEqual(request.TargetVersions, []ModuleVersion{{Module: "b", Version: 2}, {Module: "a", Version: 1}}) {
		t.Fatal("generation mutated caller selection")
	}
	request.Modules[0], request.Modules[1] = "a", "b"
	request.TargetVersions[0], request.TargetVersions[1] = request.TargetVersions[1], request.TargetVersions[0]
	repeated, err := stores.ReferenceSchemaGenerate(context.Background(), request)
	if err != nil || !reflect.DeepEqual(result, repeated) {
		t.Fatal("request order changed deterministic artifact bytes")
	}
	result.Artifacts[0].SQL = "caller mutation"
	result.Artifacts[0].SourceDigest[0] ^= 1
	result.Artifacts[0].ArtifactDigest[0] ^= 1
	result.Artifacts[0].MigrationID = "changed"
	again, err := stores.ReferenceSchemaGenerate(context.Background(), request)
	if err != nil || !reflect.DeepEqual(again, repeated) {
		t.Fatal("returned artifacts alias immutable source or another result")
	}
}

func TestReferenceSchemaGenerateArtifactDigestIndependentOracle(t *testing.T) {
	history := schemaGenerationHistory(t, "physical", []schemaGenerationStep{{7, "a", "chosen", "SELECT 7;\n", migrations.TransactionModeNone}})
	result, err := schemaGenerationStores(history).ReferenceSchemaGenerate(context.Background(), schemaGenerationRequest("a", 7))
	if err != nil || len(result.Artifacts) != 1 {
		t.Fatal("could not generate digest fixture")
	}
	artifact, native := result.Artifacts[0], history.history[0]
	var wire bytes.Buffer
	number := func(value uint64) {
		if err := binary.Write(&wire, binary.BigEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	text := func(value string) { number(uint64(len(value))); wire.WriteString(value) }
	text("golib/reference/migrations/v1/schema-artifact")
	wire.Write(artifact.SourceDigest[:])
	text("a")
	text("7_chosen")
	number(7)
	number(uint64(migrations.TransactionModeNone))
	text(native.Checksum().String())
	text("SELECT 7;\n")
	if artifact.ArtifactDigest != sha256.Sum256(wire.Bytes()) {
		t.Fatal("artifact digest differs from its independent canonical encoding")
	}
	changed := schemaGenerationHistory(t, "physical", []schemaGenerationStep{{7, "a", "chosen", "SELECT 8;\n", migrations.TransactionModeNone}})
	other, err := schemaGenerationStores(changed).ReferenceSchemaGenerate(context.Background(), schemaGenerationRequest("a", 7))
	if err != nil || artifact.ArtifactDigest == other.Artifacts[0].ArtifactDigest || artifact.SourceDigest == other.Artifacts[0].SourceDigest {
		t.Fatal("changed native SQL retained an old digest")
	}
}

func TestReferenceSchemaGenerateBudgetsRejectWholeResultWithoutPrefix(t *testing.T) {
	for _, fixture := range []struct {
		name  string
		count int
		sql   string
		valid bool
	}{
		{"exact_artifacts", 4096, "SELECT 1", true},
		{"too_many_artifacts", 4097, "SELECT 1", false},
		{"exact_sql", 1, strings.Repeat("x", 1<<20), true},
		{"too_large_sql", 1, strings.Repeat("x", (1<<20)+1), false},
		{"exact_aggregate_sql", 16, strings.Repeat("x", 1<<20), true},
		{"too_large_aggregate_sql", 17, strings.Repeat("x", 1<<20), false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			steps := make([]schemaGenerationStep, fixture.count)
			for i := range steps {
				steps[i] = schemaGenerationStep{migrations.Version(i + 1), "a", "step", fixture.sql, 0}
			}
			stores := schemaGenerationStores(schemaGenerationHistory(t, "", steps))
			result, err := stores.ReferenceSchemaGenerate(context.Background(), schemaGenerationRequest("a", uint64(fixture.count)))
			if fixture.valid {
				if err != nil || len(result.Artifacts) != fixture.count {
					t.Fatal("inclusive output budget rejected a valid complete result")
				}
			} else {
				assertSchemaGenerationInvalid(t, result, err)
			}
		})
	}
	for _, nameBytes := range []int{126, 127} {
		stores := schemaGenerationStores(schemaGenerationHistory(t, "", []schemaGenerationStep{
			{1, "a", "first", "SELECT 1", 0},
			{2, "a", strings.Repeat("a", nameBytes), "SELECT 2", 0},
		}))
		result, err := stores.ReferenceSchemaGenerate(context.Background(), schemaGenerationRequest("a", 2))
		if nameBytes == 126 {
			if err != nil || len(result.Artifacts[1].MigrationID) != 128 {
				t.Fatal("inclusive migration identity budget rejected")
			}
		} else {
			assertSchemaGenerationInvalid(t, result, err)
		}
	}
}

func TestReferenceSchemaGenerateModuleSelectionBounds(t *testing.T) {
	for _, count := range []int{128, 129} {
		steps := make([]schemaGenerationStep, count)
		request := ReferenceSchemaGenerateRequest{}
		for i := range steps {
			owner := ModuleID("module_" + strconv.Itoa(i))
			steps[i] = schemaGenerationStep{migrations.Version(i + 1), owner, "step", "SELECT 1", 0}
			request.Modules = append(request.Modules, owner)
			request.TargetVersions = append(request.TargetVersions, ModuleVersion{Module: string(owner), Version: uint64(i + 1)})
		}
		result, err := schemaGenerationStores(schemaGenerationHistory(t, "", steps)).ReferenceSchemaGenerate(context.Background(), request)
		if count == 128 {
			if err != nil || len(result.Artifacts) != count {
				t.Fatal("inclusive module selection budget rejected")
			}
		} else {
			assertSchemaGenerationInvalid(t, result, err)
		}
	}
}

func TestReferenceSchemaGenerateCancellationReturnsNoPrefix(t *testing.T) {
	stores := schemaGenerationStores(schemaGenerationHistory(t, "", []schemaGenerationStep{{1, "a", "first", "SELECT 1", 0}, {2, "a", "second", "SELECT 2", 0}}))
	request := schemaGenerationRequest("a", 2)
	result, err := stores.ReferenceSchemaGenerate(nil, request)
	assertSchemaGenerationInvalid(t, result, err)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	for _, ctx := range []context.Context{cancelled, expired} {
		result, err := stores.ReferenceSchemaGenerate(ctx, request)
		if !errors.Is(err, ctx.Err()) || len(result.Artifacts) != 0 {
			t.Fatal("cancelled generation returned success or a partial prefix")
		}
	}
	ctx, cancelDuring := context.WithCancel(context.Background())
	defer cancelDuring()
	during := &schemaGenerationCancelContext{Context: ctx, cancel: cancelDuring, remaining: 5}
	result, err = stores.ReferenceSchemaGenerate(during, request)
	if !errors.Is(err, context.Canceled) || len(result.Artifacts) != 0 {
		t.Fatal("cancellation while generating returned success or a partial prefix")
	}
}

type schemaGenerationStep struct {
	version migrations.Version
	owner   ModuleID
	name    string
	sql     string
	mode    migrations.TransactionMode
}

func schemaGenerationHistory(t *testing.T, namespace string, steps []schemaGenerationStep) migrationHistory {
	t.Helper()
	history := migrationHistory{namespace: namespace, owners: make(map[migrations.Version]ModuleID)}
	for _, step := range steps {
		native, err := migrations.NewMigration(step.version, step.name, step.mode, step.sql, "")
		if err != nil {
			t.Fatal(err)
		}
		history.history = append(history.history, native)
		history.owners[step.version] = step.owner
	}
	return history
}

func schemaGenerationStores(histories ...migrationHistory) StoreSet {
	return StoreSet{state: &storeState{productionProxyHistory: histories}}
}

func schemaGenerationRequest(owner ModuleID, version uint64) ReferenceSchemaGenerateRequest {
	return ReferenceSchemaGenerateRequest{Modules: []ModuleID{owner}, TargetVersions: []ModuleVersion{{Module: string(owner), Version: version}}}
}

func assertSchemaGenerationInvalid(t *testing.T, result ReferenceSchemaGenerateResult, err error) {
	t.Helper()
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || len(result.Artifacts) != 0 {
		t.Fatal("invalid selection or budget returned success or partial artifacts")
	}
}

type schemaGenerationCancelContext struct {
	context.Context
	cancel    context.CancelFunc
	remaining int
}

func (ctx *schemaGenerationCancelContext) Err() error {
	ctx.remaining--
	if ctx.remaining == 0 {
		ctx.cancel()
	}
	return ctx.Context.Err()
}

// A duplicated ledger namespace is a configuration fault: generation returns
// the catalog's typed refusal, never a retryable Unavailable.
func TestReferenceSchemaGenerateKeepsCatalogConfigurationError(t *testing.T) {
	owner := ModuleID("synthetic/owner")
	stores := schemaGenerationStores(
		migrationHistory{namespace: "identity_a", owners: map[migrations.Version]ModuleID{1: owner}},
		migrationHistory{namespace: "identity_a", owners: map[migrations.Version]ModuleID{2: owner}},
	)
	_, err := stores.ReferenceSchemaGenerate(context.Background(), schemaGenerationRequest(owner, 1))
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_migration_namespace" {
		t.Fatal("schema generation did not keep the catalog configuration error", err)
	}
}

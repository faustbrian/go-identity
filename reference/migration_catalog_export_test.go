package reference

import (
	"context"
	"fmt"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// MigrationHistoryShapeForTest is one catalog namespace's ordered steps as
// "version name checksum", with the accepted variants a ledger may resolve
// to instead.
type MigrationHistoryShapeForTest struct {
	Steps    []string
	Variants []MigrationVariantShapeForTest
}

// MigrationVariantShapeForTest is one accepted variant and the number of its
// leading steps a ledger must already hold to resolve to it.
type MigrationVariantShapeForTest struct {
	Steps []string
	Held  int
}

// Continues reports whether a ledger holding exactly applied resolves, in
// this history, to steps it is a prefix of, as migrationHistory.resolve does.
func (h MigrationHistoryShapeForTest) Continues(applied []string) bool {
	prefix := func(steps []string) bool {
		if len(steps) < len(applied) {
			return false
		}
		for i := range applied {
			if steps[i] != applied[i] {
				return false
			}
		}
		return true
	}
	if prefix(h.Steps) {
		return true
	}
	matched := 0
	for _, v := range h.Variants {
		if len(applied) >= v.Held && prefix(v.Steps) {
			matched++
		}
	}
	return matched == 1
}

func shapeSteps(steps []migrations.Migration) []string {
	out := make([]string, 0, len(steps))
	for _, step := range steps {
		out = append(out, fmt.Sprintf("%d %s %x", step.Version(), step.Name(), step.Checksum()))
	}
	return out
}

// MigrationCatalogShapeForTest returns each catalog namespace's history shape,
// so a test can compare the histories two feature selections compose.
func MigrationCatalogShapeForTest(ctx context.Context, s StoreSet) (map[string]MigrationHistoryShapeForTest, error) {
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	shape := make(map[string]MigrationHistoryShapeForTest, len(catalog))
	for _, h := range catalog {
		got := shape[h.namespace]
		got.Steps = append(got.Steps, shapeSteps(h.history)...)
		for _, v := range h.variants {
			got.Variants = append(got.Variants, MigrationVariantShapeForTest{Steps: shapeSteps(v.steps), Held: v.held})
		}
		shape[h.namespace] = got
	}
	return shape, nil
}

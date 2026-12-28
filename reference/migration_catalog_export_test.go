package reference

import (
	"context"
	"fmt"
)

// MigrationCatalogShapeForTest returns each catalog namespace's ordered
// steps as "version name checksum", so a test can compare the histories two
// feature selections compose.
func MigrationCatalogShapeForTest(ctx context.Context, s StoreSet) (map[string][]string, error) {
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	shape := make(map[string][]string, len(catalog))
	for _, h := range catalog {
		for _, step := range h.history {
			shape[h.namespace] = append(shape[h.namespace], fmt.Sprintf("%d %s %x", step.Version(), step.Name(), step.Checksum()))
		}
	}
	return shape, nil
}

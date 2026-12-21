package identitytest_test

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

func ExampleNewValkeyNamespaceFixture() {
	checkTrackedKeys := func(t *testing.T) {
		t.Helper()
		// These are ordinary synthetic keys, not a native adapter key format.
		keys := map[string]string{"another-fixture": "preserve"}
		t.Run("owned fixture", func(t *testing.T) {
			var tracked []string
			namespace, err := identitytest.NewValkeyNamespaceFixture(t, time.Second, func(ctx context.Context, _ string) error {
				for _, key := range tracked {
					if err := ctx.Err(); err != nil {
						return err
					}
					delete(keys, key)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			key := namespace + ":synthetic-key"
			tracked = append(tracked, key)
			keys[key] = "synthetic value"
		})
		if len(keys) != 1 || keys["another-fixture"] != "preserve" {
			t.Fatal("cleanup crossed fixture ownership")
		}
	}
	_ = checkTrackedKeys
}

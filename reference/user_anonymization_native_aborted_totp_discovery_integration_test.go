//go:build integration

package reference_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func verifyReferenceAbortedTOTPDiscovery(t *testing.T, ctx context.Context, w *reference.UserAnonymizationTOTPAbortedEnrollmentOutputWorker, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, held bool) identity.CommandID {
	t.Helper()
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		t.Fatal("discovery requires the genuine denied enrollment identifier")
	}
	var after, discovered identity.CommandID
	seen := make(map[identity.CommandID]bool)
	advanced := false
	// This fixture has two enrollment mappings: the genuine denied original
	// and the successful enrollment. Bound work even if continuation regresses.
	for pageIndex := 0; pageIndex < 4; pageIndex++ {
		page, err := w.Discover(ctx, scope, after, 1)
		if err != nil {
			t.Fatal("discover the genuine enrollment custody", err)
		}
		if held {
			if !page.Held || len(page.Originals) != 0 || page.More || page.NextAfter != "" {
				t.Fatal("held discovery must return no original or traversal progress")
			}
			return ""
		}
		if page.Held || len(page.Originals) > 1 {
			t.Fatal("unheld discovery must respect the one-entry page budget")
		}
		for _, candidate := range page.Originals {
			if candidate != original || discovered != "" {
				t.Fatal("discovery must positively return only the sole denied original once")
			}
			discovered = candidate
		}
		if !page.More {
			if page.NextAfter != "" || !advanced || discovered == "" {
				t.Fatal("discovery must advance and exhaust with the genuine original identified")
			}
			return discovered
		}
		if _, err := identity.ParseCommandID(string(page.NextAfter)); err != nil || page.NextAfter == after || seen[page.NextAfter] {
			t.Fatal("discovery continuation must advance through distinct genuine command identifiers")
		}
		seen[page.NextAfter] = true
		after = page.NextAfter
		advanced = true
	}
	t.Fatal("discovery did not exhaust the finite genuine enrollment fixture")
	return ""
}

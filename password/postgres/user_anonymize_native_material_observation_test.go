package passwordpostgres

import (
	"context"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeNativeMaterialObservationRejectsUnusableWork(t *testing.T) {
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var absent *Repository
	for _, repository := range []*Repository{absent, {}} {
		for _, ctx := range []context.Context{nil, context.Background(), bounded} {
			got, err := repository.observeUserAnonymizeNativeMaterial(ctx, nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{})
			if err == nil || got != 0 {
				t.Fatal("unusable borrowed work returned native material evidence")
			}
		}
	}
}

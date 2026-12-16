package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizePasswordChangeOutputMappingCandidatesRejectsUnboundedWork(t *testing.T) {
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var coordinator *Coordinator
	for _, ctx := range []context.Context{nil, context.WithoutCancel(t.Context()), bounded} {
		page, err := coordinator.ListUserAnonymizePasswordChangeOutputMappingCandidates(ctx, nil, UserAnonymizeCascadeScope{}, UserAnonymizePasswordChangeOutputSelection{}, UserAnonymizePasswordChangeOutputMappingCursor{}, 32)
		if !errors.As(err, new(identity.InvalidInputError)) || len(page.Originals) != 0 || page.More || page.Held || page.Next.position != nil {
			t.Fatal("unbounded discovery gained a mapping result", page, err)
		}
	}
	cancel()
	if page, err := coordinator.ListUserAnonymizePasswordChangeOutputMappingCandidates(bounded, nil, UserAnonymizeCascadeScope{}, UserAnonymizePasswordChangeOutputSelection{}, UserAnonymizePasswordChangeOutputMappingCursor{}, 32); !errors.Is(err, context.Canceled) || len(page.Originals) != 0 {
		t.Fatal("cancelled discovery gained a mapping result", page, err)
	}
}

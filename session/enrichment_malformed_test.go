package session_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestSnapshotMalformedOutputClassificationSurvivesOptionalComposition(t *testing.T) {
	record, _ := session.NewSession(sessionSpec(t))
	snapshot := displaySnapshot(t, 1, "label")
	for _, policy := range []session.EnrichmentFailurePolicy{session.EnrichmentFail, session.EnrichmentOmit} {
		config := enrichmentConfig()
		config.FailurePolicy = policy
		inner, err := session.NewSnapshotEnrichmentService(snapshotDisplayEnricher(func(context.Context, session.Session, session.EnrichmentSchema, session.EnrichmentSnapshot) (session.Enrichment, error) {
			return session.Enrichment{Values: []string{"too", "many"}}, nil
		}), config)
		if err != nil {
			t.Fatal(err)
		}
		for _, wrapped := range []bool{false, true} {
			outer, err := session.NewEnrichmentService(displayEnricher(func(ctx context.Context, source session.Session, _ session.EnrichmentSchema) (session.Enrichment, error) {
				projection, err := inner.Enrich(ctx, source, snapshot)
				if wrapped && err != nil {
					err = fmt.Errorf("display adapter: %w", err)
				}
				return projection, err
			}), config)
			if err != nil {
				t.Fatal(err)
			}
			got, err := outer.Enrich(context.Background(), record)
			var malformed session.EnrichmentMalformedOutputError
			if got.Values != nil || !errors.Is(err, session.ErrUnavailable) || !errors.As(err, &malformed) {
				t.Fatal("malformed successful snapshot output was omitted or lost classification", err)
			}
		}
	}
}

func TestMalformedOutputClassificationPreservesLegacyEqualityAndCancellation(t *testing.T) {
	record, _ := session.NewSession(sessionSpec(t))
	for _, policy := range []session.EnrichmentFailurePolicy{session.EnrichmentFail, session.EnrichmentOmit} {
		config := enrichmentConfig()
		config.FailurePolicy = policy
		legacy, err := session.NewEnrichmentService(displayEnricher(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
			return session.Enrichment{}, nil
		}), config)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := legacy.Enrich(context.Background(), record); err != session.ErrUnavailable || got.Values != nil {
			t.Fatal("legacy malformed-output sentinel changed", err)
		}
	}
	config := enrichmentConfig()
	config.FailurePolicy = session.EnrichmentOmit
	ordinary, _ := session.NewEnrichmentService(displayEnricher(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
		return session.Enrichment{}, errors.New("synthetic callback failure")
	}), config)
	if got, err := ordinary.Enrich(context.Background(), record); err != nil || got.Values != nil {
		t.Fatal("ordinary callback omission changed", err)
	}
	for _, cancellation := range []error{context.Canceled, context.DeadlineExceeded} {
		service, _ := session.NewEnrichmentService(displayEnricher(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
			return session.Enrichment{}, errors.Join(session.EnrichmentMalformedOutputError{}, cancellation)
		}), config)
		got, err := service.Enrich(context.Background(), record)
		var cancelled identity.CancelledError
		var deadline identity.DeadlineExceededError
		if got.Values != nil || !(errors.As(err, &cancelled) || errors.As(err, &deadline)) {
			t.Fatal("classified failure overrode cancellation", err)
		}
	}
}

func TestClassifiedMalformedOutputIsNotAnOptionalCallbackError(t *testing.T) {
	record, _ := session.NewSession(sessionSpec(t))
	for _, reported := range []error{
		session.EnrichmentMalformedOutputError{},
		fmt.Errorf("synthetic wrapper: %w", session.EnrichmentMalformedOutputError{}),
	} {
		config := enrichmentConfig()
		config.FailurePolicy = session.EnrichmentOmit
		service, err := session.NewEnrichmentService(displayEnricher(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
			return session.Enrichment{}, reported
		}), config)
		if err != nil {
			t.Fatal(err)
		}
		got, err := service.Enrich(context.Background(), record)
		var malformed session.EnrichmentMalformedOutputError
		if got.Values != nil || !errors.Is(err, session.ErrUnavailable) || !errors.As(err, &malformed) {
			t.Fatal("typed malformed-output callback error was suppressed", err)
		}
	}
}

func TestSnapshotClassifiesAllMalformedSuccessfulOutput(t *testing.T) {
	record, _ := session.NewSession(sessionSpec(t))
	snapshot := displaySnapshot(t, 1, "label")
	for _, values := range [][]string{nil, {}, {"too", "many"}, {"123456789"}, {string([]byte{0xff})}} {
		service, err := session.NewSnapshotEnrichmentService(snapshotDisplayEnricher(func(context.Context, session.Session, session.EnrichmentSchema, session.EnrichmentSnapshot) (session.Enrichment, error) {
			return session.Enrichment{Values: values}, nil
		}), enrichmentConfig())
		if err != nil {
			t.Fatal(err)
		}
		got, err := service.Enrich(context.Background(), record, snapshot)
		var malformed session.EnrichmentMalformedOutputError
		if got.Values != nil || !errors.Is(err, session.ErrUnavailable) || !errors.As(err, &malformed) {
			t.Fatal("snapshot malformed-success failure was not classified", err)
		}
	}
}

package postgres

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
)

func TestUsageSelectionRequiresConfiguredBound(t *testing.T) {
	configuration, _ := recordFixture(t)
	if err := validateServiceConfigurations(ServiceConfig{Configuration: configuration}); err != nil {
		t.Fatal("default configuration acquired usage prerequisite", err)
	}
	invalid := apikey.UsageObserver{}
	if err := validateServiceConfigurations(ServiceConfig{Configuration: configuration, Usage: &invalid}); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("explicit absent usage policy admitted", err)
	}
	observer, _ := apikey.NewUsageObserver(time.Hour)
	if err := validateServiceConfigurations(ServiceConfig{Configuration: configuration, Usage: &observer}); err != nil {
		t.Fatal("valid explicit usage profile denied", err)
	}
}

func TestLastUsedProjectionDoesNotRewriteCanonicalCredentialBytes(t *testing.T) {
	configuration, record := recordFixture(t)
	before, err := encodeRecord(record, configuration)
	if err != nil {
		t.Fatal(err)
	}
	record.LastUsedAt = record.CreatedAt.Add(time.Minute)
	after, err := encodeRecord(record, configuration)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("display-only usage changed canonical credential bytes", err)
	}
	restored, err := decodeRecord(after, configuration)
	if err != nil || !restored.LastUsedAt.IsZero() {
		t.Fatal("credential storage acquired observational authority", err)
	}
}

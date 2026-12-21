package apikey_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
)

func TestUsageObserverPersistsOnlyMonotonicIntervalBoundaries(t *testing.T) {
	observer, err := apikey.NewUsageObserver(time.Minute)
	if err != nil || observer.Validate() != nil || observer.MinimumInterval() != time.Minute {
		t.Fatal("explicit bounded usage policy", err)
	}
	at := time.Date(2026, 12, 21, 12, 0, 0, 123000, time.UTC)
	for _, specimen := range []struct {
		name              string
		previous, success time.Time
		want              time.Time
		write             bool
	}{
		{"first successful use", time.Time{}, at, at, true},
		{"original replay", at, at, at, false},
		{"reverse clock offset", at, at.Add(-time.Microsecond), at, false},
		{"inside write interval", at, at.Add(time.Minute - time.Microsecond), at, false},
		{"exact interval", at, at.Add(time.Minute), at.Add(time.Minute), true},
		{"later successful use", at, at.Add(2 * time.Hour), at.Add(2 * time.Hour), true},
	} {
		t.Run(specimen.name, func(t *testing.T) {
			next, write, err := observer.Observe(specimen.previous, specimen.success)
			if err != nil || !next.Equal(specimen.want) || write != specimen.write || next.Location() != time.UTC {
				t.Fatal("usage sampling changed monotonic timestamp or write bound", write, err)
			}
		})
	}
}

func TestUsageObserverRejectsAbsentOrNoncanonicalTimesAndPolicies(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Microsecond, time.Nanosecond, time.Microsecond + time.Nanosecond} {
		if _, err := apikey.NewUsageObserver(interval); !errors.Is(err, apikey.ErrInvalid) {
			t.Fatal("invalid usage interval admitted", interval, err)
		}
	}
	observer, _ := apikey.NewUsageObserver(time.Microsecond)
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for _, specimen := range []struct{ previous, success time.Time }{
		{at, time.Time{}},
		{at.Add(time.Nanosecond), at},
		{at, at.Add(time.Nanosecond)},
		{time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), at},
	} {
		if _, _, err := observer.Observe(specimen.previous, specimen.success); !errors.Is(err, apikey.ErrInvalid) {
			t.Fatal("invalid usage timestamp admitted", err)
		}
	}
	if _, _, err := (apikey.UsageObserver{}).Observe(time.Time{}, at); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("absent selected observer admitted", err)
	}
}

func TestLastUsedProjectionNeverRenewsOriginalVerificationAuthority(t *testing.T) {
	result, configuration, now := organizationVerificationResult(t)
	now = result.Result.VerifiedAt.Add(time.Second)
	originalUntil := result.Result.ValidUntil
	originalRecord := result.Result.Record
	result.Result.Record.LastUsedAt = now.Add(24 * time.Hour)
	if result.Result.ValidateAt(configuration, now) != nil || result.Result.ValidUntil != originalUntil || result.Result.Record.Version != originalRecord.Version || result.Result.Record.AuthorityVersion != originalRecord.AuthorityVersion || result.Result.Record.ExpiresAt != originalRecord.ExpiresAt {
		t.Fatal("display-only usage changed credential identity, epochs or validity")
	}
	if result.Result.ValidateAt(configuration, originalUntil) == nil {
		t.Fatal("usage projection renewed expired verification evidence")
	}
}

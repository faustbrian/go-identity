package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPhonePurposeOnlineMigrationSource(t *testing.T) {
	source := PhonePurposeOnlineMigrationSource{Schema: "otp_store", Version: 101, ValidationVersion: 102}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("phone purpose requires separate expansion and validation", err)
	}
	legacy, err := (PhonePurposeMigrationSource{Schema: source.Schema, Version: source.Version}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for index, version := range []migrations.Version{101, 102} {
		step := history[index]
		if step.Version() != version || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("phone purpose steps must be transactional and forward-only")
		}
	}
	if sql := history[0].UpSQL(); strings.Count(sql, " NOT VALID") != 1 || strings.Replace(sql, " NOT VALID", "", 1) != legacy[0].UpSQL() {
		t.Fatal("online expansion changed the published purpose predicate or predecessor")
	}
	const validation = "SET LOCAL lock_timeout='5s';\nALTER TABLE \"otp_store\".challenges VALIDATE CONSTRAINT challenges_purpose_v2;\n"
	if history[1].UpSQL() != validation {
		t.Fatal("phone purpose validation must use a separate lock-bounded transaction")
	}
	for _, invalid := range []PhonePurposeOnlineMigrationSource{
		{}, {Version: 101, ValidationVersion: 102},
		{Schema: "public", Version: 101, ValidationVersion: 102},
		{Schema: "otp\";DROP SCHEMA identity", Version: 101, ValidationVersion: 102},
		{Schema: "otp_store", ValidationVersion: 102},
		{Schema: "otp_store", Version: 101},
		{Schema: "otp_store", Version: 101, ValidationVersion: 101},
		{Schema: "otp_store", Version: 102, ValidationVersion: 101},
		{Schema: "otp_store", Version: migrations.Version(math.MaxInt64) + 1, ValidationVersion: migrations.Version(math.MaxInt64) + 2},
		{Schema: "otp_store", Version: 101, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := invalid.Load(t.Context()); err == nil || len(history) != 0 {
			t.Fatal("unsafe phone purpose configuration emitted executable history")
		}
	}
	if history, err := source.Load(nil); err == nil || len(history) != 0 {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("cancellation lost", err)
	}
	if _, err := (PhonePurposeOnlineMigrationSource{Schema: strings.Repeat("a", 63), Version: migrations.Version(math.MaxInt64) - 1, ValidationVersion: migrations.Version(math.MaxInt64)}).Load(t.Context()); err != nil {
		t.Fatal("bounded schema/version rejected", err)
	}
}

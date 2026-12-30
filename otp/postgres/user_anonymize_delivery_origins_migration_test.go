package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeDeliveryOriginsMigrationRejectsUnsafeInput(t *testing.T) {
	for _, source := range []UserAnonymizeDeliveryOriginsMigrationSource{
		{}, {Schema: "public", Version: 104}, {Schema: "otp_store;drop", Version: 104},
		{Schema: "otp_store"}, {Schema: "otp_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		history, err := source.Load(context.Background())
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || len(history) != 0 {
			t.Fatal("unsafe native origin installation accepted", err)
		}
	}
	source := UserAnonymizeDeliveryOriginsMigrationSource{Schema: "otp_store", Version: 104}
	if history, err := source.Load(nil); err == nil || len(history) != 0 {
		t.Fatal("nil installation context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("cancelled installation accepted", err)
	}
}

func TestUserAnonymizeDeliveryOriginsMFALoginMigrationSwapsInOrder(t *testing.T) {
	for _, source := range []UserAnonymizeDeliveryOriginsMFALoginMigrationSource{
		{}, {Schema: "public", Version: 105, ValidationVersion: 106, SwapVersion: 107},
		{Schema: "otp_store;drop", Version: 105, ValidationVersion: 106, SwapVersion: 107},
		{Schema: "otp_store", ValidationVersion: 106, SwapVersion: 107},
		{Schema: "otp_store", Version: 105, ValidationVersion: 105, SwapVersion: 107},
		{Schema: "otp_store", Version: 105, ValidationVersion: 107, SwapVersion: 106},
		{Schema: "otp_store", Version: 105, ValidationVersion: 106, SwapVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		history, err := source.Load(context.Background())
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || len(history) != 0 {
			t.Fatal("unsafe MFA login widening accepted", source, err)
		}
	}
	source := UserAnonymizeDeliveryOriginsMFALoginMigrationSource{Schema: "otp_store", Version: 105, ValidationVersion: 106, SwapVersion: 107}
	var absent context.Context
	if history, err := source.Load(absent); err == nil || len(history) != 0 {
		t.Fatal("nil widening context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("cancelled widening accepted", err)
	}
	history, err := source.Load(context.Background())
	if err != nil || len(history) != 3 {
		t.Fatal("MFA login widening unavailable", err)
	}
	// The temporary check is added NOT VALID, validated alone, and only then
	// replaces the original under the canonical name.
	want := []struct {
		version migrations.Version
		name    string
		has     []string
	}{
		// The landed SQL spells the names out; they must stay the kernel's
		// shared names, which both readiness queries read.
		{105, "identity_otp_delivery_origins_mfa_login_expand", []string{"lock_timeout", `ALTER TABLE "otp_store".user_anonymize_delivery_origins`, kernel.OTPDeliveryOriginTemporaryPurposeCheck + " CHECK(command_purpose IN('identity.otp.send','identity.mfa.otp-send')) NOT VALID"}},
		{106, "identity_otp_delivery_origins_mfa_login_validate", []string{"lock_timeout", "VALIDATE CONSTRAINT " + kernel.OTPDeliveryOriginTemporaryPurposeCheck}},
		{107, "identity_otp_delivery_origins_mfa_login_swap", []string{"lock_timeout", "DROP CONSTRAINT " + kernel.OTPDeliveryOriginOriginalPurposeCheck, "RENAME CONSTRAINT " + kernel.OTPDeliveryOriginTemporaryPurposeCheck + " TO " + kernel.OTPDeliveryOriginPurposeCheck}},
	}
	for i, step := range history {
		if step.Version() != want[i].version || step.Name() != want[i].name || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("widening step out of order", i, step.Version(), step.Name())
		}
		for _, fragment := range want[i].has {
			if !strings.Contains(step.UpSQL(), fragment) {
				t.Fatal(step.Name(), "lacks", fragment)
			}
		}
	}
}

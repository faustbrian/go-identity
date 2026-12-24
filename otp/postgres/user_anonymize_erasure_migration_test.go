package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeErasureMigrationRejectsUnsafeInput(t *testing.T) {
	for _, source := range []UserAnonymizeErasureMigrationSource{
		{}, {Schema: "public", Version: 105}, {Schema: "otp_store;drop", Version: 105},
		{Schema: "otp_store"}, {Schema: "otp_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		history, err := source.Load(context.Background())
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || len(history) != 0 {
			t.Fatal("unsafe erasure installation accepted", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := (UserAnonymizeErasureMigrationSource{Schema: "otp_store", Version: 105}).Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("cancelled installation accepted", err)
	}
}

// The step bounds its locks, refuses unexpected prior guards, and adds only
// the narrow anonymization transitions.
func TestUserAnonymizeErasureMigrationShape(t *testing.T) {
	history, err := (UserAnonymizeErasureMigrationSource{Schema: "otp_store", Version: 105}).Load(context.Background())
	if err != nil || len(history) != 2 || history[1].Version() != 106 || !strings.Contains(history[1].UpSQL(), "VALIDATE CONSTRAINT otp_challenge_anonymized_v1") {
		t.Fatal("erasure migration must validate its check in a second step", err)
	}
	sql := history[0].UpSQL()
	for _, want := range []string{
		"SET LOCAL lock_timeout='2s'",
		"otp guards are not the original definitions",
		`CREATE OR REPLACE FUNCTION "otp_store".guard_challenge()`,
		`CREATE OR REPLACE FUNCTION "otp_store".guard_lockout()`,
		`CREATE OR REPLACE FUNCTION "otp_store".guard_issuance_family()`,
		"OTP anonymization erasure lacks a pending cascade",
		"m.consumer_id='identity/otp'",
		"OTP anonymized custody is immutable",
		"OLD.kind='subject'",
		"CHECK(anonymized_at IS NULL OR (isfinite(anonymized_at) AND state NOT IN('issued','reserved'))) NOT VALID",
		"user_anonymize_lockout_deletions",
	} {
		if !strings.Contains(sql, want) {
			t.Fatal("erasure migration lacks", want)
		}
	}
	if strings.Contains(sql, "@schema@") {
		t.Fatal("unexpanded schema placeholder")
	}
	d, err := userAnonymizeErasureGuards()
	if err != nil || d.newChallenge == d.challenge || d.newLockout == d.lockout || d.newFamily == d.family ||
		!strings.Contains(d.newLockout, "OTP lockout retention required") || !strings.Contains(d.newChallenge, "OTP immutable custody or version conflict") {
		t.Fatal("replaced guards do not extend the originals", err)
	}
}

func TestNewAnonymizedOTPCompletionRejectsUnsafeConfiguration(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{3})
	if err != nil {
		t.Fatal(err)
	}
	valid := OTPAnonymizationCompletionConfiguration{Schema: "otp_store", MaximumDuration: time.Second, LockoutKey: [32]byte{1},
		ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{2}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: key}}
	for name, mutate := range map[string]func(*OTPAnonymizationCompletionConfiguration){
		"schema":      func(c *OTPAnonymizationCompletionConfiguration) { c.Schema = "public" },
		"duration":    func(c *OTPAnonymizationCompletionConfiguration) { c.MaximumDuration = 0 },
		"lockout key": func(c *OTPAnonymizationCompletionConfiguration) { c.LockoutKey = [32]byte{} },
		"contract":    func(c *OTPAnonymizationCompletionConfiguration) { c.ConsumerContract.Version = 0 },
		"fingerprint": func(c *OTPAnonymizationCompletionConfiguration) { c.ConsumerContract.Fingerprint = [32]byte{} },
		"retention":   func(c *OTPAnonymizationCompletionConfiguration) { c.RetentionPolicyVersion = 0 },
		"current key": func(c *OTPAnonymizationCompletionConfiguration) { c.CurrentKeyVersion = 2 },
		"no keys":     func(c *OTPAnonymizationCompletionConfiguration) { c.RetainedKeys = nil },
		"zero key value": func(c *OTPAnonymizationCompletionConfiguration) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: {}}
		},
	} {
		c := valid
		mutate(&c)
		if _, err := NewAnonymizedOTPCompletion(nil, c); err == nil {
			t.Fatal("unsafe completion configuration accepted", name)
		}
	}
	var nilCompletion *AnonymizedOTPCompletion
	if _, err := nilCompletion.Complete(context.Background(), kernel.UserAnonymizeCascadeScope{}); err == nil {
		t.Fatal("nil completion ran")
	}
	if _, err := nilCompletion.ReadUserAnonymizeOTPCompletion(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}); err == nil {
		t.Fatal("nil completion source read")
	}
}

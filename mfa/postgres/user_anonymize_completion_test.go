package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeMFACompletionAuthenticatesOriginalEvidence(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "subject", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}
	store := &UserAnonymizeMFACompletion{
		selection: kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1},
		keys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key},
	}
	when := time.Unix(100, 1000).UTC()
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: 1, ConsumerID: "identity/mfa", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: strings.Repeat("a", 64), EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: when.UnixMicro(),
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(spec, key)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := ack.MarshalBinary()
	row := storedUserAnonymizeMFACompletion{wire: wire, occurred: when, keyVersion: 5, checkpoint: "1",
		commandID: "AgICAgICAgICAgICAgICAg", manifest: "identity-lifecycle-consumers-v1", event: spec.EventID, eventSchema: 1, contractVersion: 1,
		contractFingerprint: append([]byte(nil), store.selection.Contract.Fingerprint[:]...)}
	row.commandKey, _ = base64.RawURLEncoding.DecodeString(row.commandID)
	if got, err := store.verify(scope, row); err != nil || got.Record() != ack.Record() {
		t.Fatal("original authenticated completion did not survive native decoding", err)
	}
	for _, variant := range []struct {
		name string
		edit func(*storedUserAnonymizeMFACompletion)
	}{
		{"changed wire", func(r *storedUserAnonymizeMFACompletion) { r.wire = append(append([]byte(nil), r.wire...), 0) }},
		{"missing key", func(r *storedUserAnonymizeMFACompletion) { r.keyVersion = 6 }},
		{"wrong consumer contract", func(r *storedUserAnonymizeMFACompletion) { r.contractVersion++ }},
		{"changed fingerprint", func(r *storedUserAnonymizeMFACompletion) { r.contractFingerprint = make([]byte, 32) }},
		{"changed event", func(r *storedUserAnonymizeMFACompletion) { r.event = strings.Repeat("b", 64) }},
		{"changed event schema", func(r *storedUserAnonymizeMFACompletion) { r.eventSchema++ }},
		{"changed checkpoint", func(r *storedUserAnonymizeMFACompletion) { r.checkpoint = "2" }},
		{"different command", func(r *storedUserAnonymizeMFACompletion) { r.commandID = "AwMDAwMDAwMDAwMDAwMDAw" }},
		{"different manifest", func(r *storedUserAnonymizeMFACompletion) { r.manifest = "identity-lifecycle-consumers-v2" }},
		{"different timestamp", func(r *storedUserAnonymizeMFACompletion) { r.occurred = r.occurred.Add(time.Microsecond) }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			changed := row
			variant.edit(&changed)
			if got, err := store.verify(scope, changed); err == nil || got.Valid() {
				t.Fatal("altered retained completion returned authenticated evidence")
			}
		})
	}
	for _, edit := range []func(*kernel.UserAnonymizeCascadeScope){
		func(s *kernel.UserAnonymizeCascadeScope) { s.CascadeID = "AwMDAwMDAwMDAwMDAwMDAw" },
		func(s *kernel.UserAnonymizeCascadeScope) { s.Generation++ },
	} {
		changed := scope
		edit(&changed)
		if got, err := store.verify(changed, row); err == nil || got.Valid() {
			t.Fatal("an exact authenticated completion crossed its original scope")
		}
	}
}

func TestUserAnonymizeMFACompletionConfig(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	valid := UserAnonymizeMFACompletionConfig{MaximumDuration: time.Second, ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}},
		RetentionPolicyVersion: 1, CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	for _, variant := range []struct {
		name string
		edit func(*UserAnonymizeMFACompletionConfig)
	}{
		{"short duration", func(c *UserAnonymizeMFACompletionConfig) { c.MaximumDuration = 0 }},
		{"long duration", func(c *UserAnonymizeMFACompletionConfig) { c.MaximumDuration = 6 * time.Second }},
		{"zero contract", func(c *UserAnonymizeMFACompletionConfig) { c.ConsumerContract.Version = 0 }},
		{"zero fingerprint", func(c *UserAnonymizeMFACompletionConfig) { c.ConsumerContract.Fingerprint = [32]byte{} }},
		{"zero retention", func(c *UserAnonymizeMFACompletionConfig) { c.RetentionPolicyVersion = 0 }},
		{"unretained current key", func(c *UserAnonymizeMFACompletionConfig) { c.CurrentKeyVersion = 6 }},
		{"mislabelled key", func(c *UserAnonymizeMFACompletionConfig) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{6: key}
			c.CurrentKeyVersion = 6
		}},
		{"no keys", func(c *UserAnonymizeMFACompletionConfig) { c.RetainedKeys = nil }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			config := valid
			variant.edit(&config)
			if _, err := config.keys(); !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("invalid completion configuration was accepted", err)
			}
		})
	}
	if keys, err := valid.keys(); err != nil || len(keys) != 1 {
		t.Fatal("valid completion configuration was refused", err)
	}
	if _, err := NewUserAnonymizeMFACompletion(nil, valid); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("completion without a pool was accepted", err)
	}
}

func TestUserAnonymizeMFAResidualSQLFollowsInstalledStorage(t *testing.T) {
	if sql, err := (userAnonymizeMFAStorage{}).residualSQL(); err != nil || sql != `SELECT false` {
		t.Fatal("an installation without MFA storage reported material", sql, err)
	}
	if _, err := (userAnonymizeMFAStorage{trustedDevices: true}).residualSQL(); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("trusted devices without erasure storage passed the residual check", err)
	}
	all := userAnonymizeMFAStorage{totp: true, otp: true, totpVerifications: true, otpVerifications: true, recovery: true,
		trustedDevices: true, trustedDeviceErasure: true, continuations: true, securityKeys: true, totpReveal: true, commandOutputs: true,
		requestMappings: true, requestInputs: true, securityKeyVerifications: true}
	sql, err := all.residualSQL()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"identity_mfa.totp_factors", "identity_mfa.otp_factors", "identity_mfa.factor_verifications",
		"identity_mfa.otp_factor_verifications", "identity_mfa.recovery_codes", "identity_mfa.trusted_devices", "identity_mfa.continuations",
		"identity_mfa.security_key_enrollments", "reveal_command_id", "identity.commands", "identity.request_key_mappings",
		"request_preparation_ciphertext", "'identity.mfa.otp-send'", "c.state IN ('aborted','pending')", "identity_mfa.security_key_factor_verifications"} {
		if !strings.Contains(sql, want) {
			t.Fatal("residual check omitted an installed material kind", want)
		}
	}
	noOutputs := all
	noOutputs.commandOutputs = false
	if sql, _ := noOutputs.residualSQL(); strings.Contains(sql, "c.preparation_ciphertext") {
		t.Fatal("residual check read command output storage that is not installed")
	}
	noInputs := all
	noInputs.requestInputs = false
	if sql, _ := noInputs.residualSQL(); strings.Contains(sql, "request_preparation_ciphertext") {
		t.Fatal("residual check read request input storage that is not installed")
	}
	noReveal := all
	noReveal.totpReveal = false
	if sql, _ := noReveal.residualSQL(); strings.Contains(sql, "reveal_command_id") {
		t.Fatal("residual check read an uninstalled TOTP URI column")
	}
}

func TestUserAnonymizeMFACompletionRefusesInvalidScope(t *testing.T) {
	store := &UserAnonymizeMFACompletion{}
	var tx pgx.Tx
	for _, scope := range []kernel.UserAnonymizeCascadeScope{
		{},
		{TenantID: "tenant", UserID: "subject", CascadeID: "not-a-cascade", Generation: 1},
		{TenantID: "tenant", UserID: "subject", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ"},
	} {
		if _, err := store.ReadUserAnonymizeMFACompletion(context.Background(), tx, scope); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("invalid scope reached storage", err)
		}
	}
}

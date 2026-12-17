package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func adminMFARecoveryIssueInputFixture(t *testing.T) (adminMFARecoveryIssueInputCodec, kernel.RequestKeyPreparationBinding, adminMFARecoveryIssueInput) {
	t.Helper()
	provider, err := keyring.New(map[string][]byte{"issue-input": bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	c := adminMFARecoveryIssueInputCodec{crypto: crypto, activeKey: "issue-input", profile: [32]byte{1}}
	k := kernel.RequestKeyPreparationBinding{
		Namespace: "administration", Scope: kernel.RequestKeyScope{TenantID: "tenant", ActorID: "administrator", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.admin.mfa-recovery-issue"},
		Admission:     kernel.RequestKeyAdmission{CommandID: "AAAAAAAAAAAAAAAAAAAABg", FingerprintKeyVersion: 3},
		Feature:       kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-recovery-issue", SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}},
		PolicyVersion: 4, IntentDigest: [32]byte{2},
	}
	in := adminMFARecoveryIssueInput{at: time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC), target: kernel.UserAuthorityAdmission{UserAuthorityVersion: 11, IdentifierAuthorityVersion: 12, CredentialAuthorityVersion: 13}, sessionID: "original-admin-session", networkDigest: [32]byte{3}}
	return c, k, in
}

func TestAdminMFARecoveryIssueInputPreservesOriginalPreparation(t *testing.T) {
	c, k, original := adminMFARecoveryIssueInputFixture(t)
	wire, err := c.seal(context.Background(), k, original)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	if bytes.Contains(wire, []byte(original.sessionID)) {
		t.Fatal("original attribution was not encrypted")
	}
	for range 2 {
		restored, err := c.open(context.Background(), k, wire)
		if err != nil || restored != original {
			t.Fatal("retry changed original time, target epochs or attribution", err)
		}
	}
	// An active key rotation must not make retained ciphertext depend on the
	// current write key; the envelope names the original unwrap key itself.
	c.activeKey = "next-write-key"
	if restored, err := c.open(context.Background(), k, wire); err != nil || restored != original {
		t.Fatal("write-key selection changed retained preparation", err)
	}
	if got := fmt.Sprintf("%+v", original); got != "postgres.adminMFARecoveryIssueInput(redacted)" {
		t.Fatal("original attribution leaked in diagnostics")
	}
}

func TestAdminMFARecoveryIssueInputBindsEveryPreparationField(t *testing.T) {
	c, k, original := adminMFARecoveryIssueInputFixture(t)
	wire, err := c.seal(context.Background(), k, original)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	changes := map[string]func(*kernel.RequestKeyPreparationBinding){
		"namespace":            func(k *kernel.RequestKeyPreparationBinding) { k.Namespace = "other" },
		"tenant":               func(k *kernel.RequestKeyPreparationBinding) { k.Scope.TenantID = "other" },
		"actor":                func(k *kernel.RequestKeyPreparationBinding) { k.Scope.ActorID = "other" },
		"actor-kind":           func(k *kernel.RequestKeyPreparationBinding) { k.Scope.ActorKind = "" },
		"method":               func(k *kernel.RequestKeyPreparationBinding) { k.Scope.Method = "PUT" },
		"route":                func(k *kernel.RequestKeyPreparationBinding) { k.Scope.RouteID = "other" },
		"command":              func(k *kernel.RequestKeyPreparationBinding) { k.Admission.CommandID = "AAAAAAAAAAAAAAAAAAAABw" },
		"fingerprint-key":      func(k *kernel.RequestKeyPreparationBinding) { k.Admission.FingerprintKeyVersion++ },
		"contributor-owner":    func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Contributor.Owner = "other" },
		"contributor-contract": func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Contributor.ContractID = "other" },
		"contributor-version":  func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Contributor.Version++ },
		"operation-owner":      func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Operation.Owner = "other" },
		"operation":            func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Operation.OperationID = "other" },
		"schema":               func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Operation.SchemaID = "other" },
		"schema-version":       func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Operation.SchemaVersion++ },
		"record-policy": func(k *kernel.RequestKeyPreparationBinding) {
			k.Feature.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"subject-policy": func(k *kernel.RequestKeyPreparationBinding) {
			k.Feature.Operation.SubjectRequirement = identity.FeatureSubjectRecord
		},
		"version-policy": func(k *kernel.RequestKeyPreparationBinding) {
			k.Feature.Operation.VersionPolicy = identity.FeatureVersionSequential
		},
		"policy": func(k *kernel.RequestKeyPreparationBinding) { k.PolicyVersion++ },
		"intent-including-recipient-reset-generation-and-session": func(k *kernel.RequestKeyPreparationBinding) { k.IntentDigest[0]++ },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			other := k
			change(&other)
			got, err := c.open(context.Background(), other, wire)
			if err == nil || got != (adminMFARecoveryIssueInput{}) {
				t.Fatal("changed binding returned original custody")
			}
		})
	}
	c.profile[0]++
	if _, err := c.open(context.Background(), k, wire); err == nil {
		t.Fatal("cross-deployment preparation accepted")
	}
}

func TestAdminMFARecoveryIssueInputRejectsInvalidNativeValues(t *testing.T) {
	c, k, original := adminMFARecoveryIssueInputFixture(t)
	changes := map[string]func(*adminMFARecoveryIssueInput){
		"zero-time":             func(in *adminMFARecoveryIssueInput) { in.at = time.Time{} },
		"nonpositive-time":      func(in *adminMFARecoveryIssueInput) { in.at = time.Unix(0, 0).UTC() },
		"sub-microsecond-time":  func(in *adminMFARecoveryIssueInput) { in.at = in.at.Add(time.Nanosecond) },
		"offset-time":           func(in *adminMFARecoveryIssueInput) { in.at = in.at.In(time.FixedZone("offset", 3600)) },
		"zero-user-epoch":       func(in *adminMFARecoveryIssueInput) { in.target.UserAuthorityVersion = 0 },
		"zero-identifier-epoch": func(in *adminMFARecoveryIssueInput) { in.target.IdentifierAuthorityVersion = 0 },
		"zero-credential-epoch": func(in *adminMFARecoveryIssueInput) { in.target.CredentialAuthorityVersion = 0 },
		"empty-session":         func(in *adminMFARecoveryIssueInput) { in.sessionID = "" },
		"oversized-session":     func(in *adminMFARecoveryIssueInput) { in.sessionID = strings.Repeat("s", 129) },
		"control-session":       func(in *adminMFARecoveryIssueInput) { in.sessionID = "session\n" },
		"invalid-utf8-session":  func(in *adminMFARecoveryIssueInput) { in.sessionID = string([]byte{255}) },
		"zero-network":          func(in *adminMFARecoveryIssueInput) { in.networkDigest = [32]byte{} },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			in := original
			change(&in)
			if wire, err := c.seal(context.Background(), k, in); err == nil || len(wire) != 0 {
				t.Fatal("invalid original preparation was encrypted")
			}
		})
	}
}

func TestAdminMFARecoveryIssueInputRejectsMalformedAuthenticatedPayload(t *testing.T) {
	c, k, in := adminMFARecoveryIssueInputFixture(t)
	aad, err := c.aad(k)
	if err != nil {
		t.Fatal(err)
	}
	stored := adminMFARecoveryIssueStoredInput{1, in.at, 11, 12, 13, in.sessionID, in.networkDigest}
	canonical, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(canonical)
	for name, plain := range map[string][]byte{
		"unknown-schema":     bytes.Replace(canonical, []byte(`"Schema":1`), []byte(`"Schema":2`), 1),
		"unknown-field":      append([]byte(`{"Unknown":1,`), canonical[1:]...),
		"duplicate-field":    append([]byte(`{"Schema":1,`), canonical[1:]...),
		"trailing-object":    append(bytes.Clone(canonical), []byte(`{}`)...),
		"noncanonical-space": append([]byte(" "), canonical...),
		"missing-fields":     []byte(`{"Schema":1}`),
		"zero-epoch":         bytes.Replace(canonical, []byte(`"UserAuthorityVersion":11`), []byte(`"UserAuthorityVersion":0`), 1),
		"malformed":          []byte(`{`),
	} {
		t.Run(name, func(t *testing.T) {
			defer clear(plain)
			sealed, err := c.crypto.Encrypt(context.Background(), envelope.EncryptRequest{Plaintext: plain, Context: aad, KeyReference: c.activeKey})
			if err != nil {
				t.Fatal(err)
			}
			wire, err := sealed.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			if got, err := c.open(context.Background(), k, wire); err == nil || got != (adminMFARecoveryIssueInput{}) {
				t.Fatal("malformed authenticated input returned custody")
			}
		})
	}
}

func TestAdminMFARecoveryIssueInputRejectsWireAndCancellation(t *testing.T) {
	c, k, in := adminMFARecoveryIssueInputFixture(t)
	wire, err := c.seal(context.Background(), k, in)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	mutated := bytes.Clone(wire)
	defer clear(mutated)
	mutated[len(mutated)-1] ^= 1
	for _, bad := range [][]byte{nil, []byte("not-an-envelope"), bytes.Repeat([]byte{1}, adminMFARecoveryIssueInputMaximumBytes+1), mutated} {
		if got, err := c.open(context.Background(), k, bad); err == nil || got != (adminMFARecoveryIssueInput{}) {
			t.Fatal("invalid ciphertext returned custody")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.seal(ctx, k, in); !errors.Is(err, context.Canceled) {
		t.Fatal("seal ignored cancellation")
	}
	if _, err := c.open(ctx, k, wire); !errors.Is(err, context.Canceled) {
		t.Fatal("open ignored cancellation")
	}
}

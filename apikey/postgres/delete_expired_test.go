package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestDeleteExpiredTombstonePreservesOwnerDigestIndependentLineage(t *testing.T) {
	c, original := recordFixture(t)
	cutoff := original.ExpiresAt
	got, changed, err := expiredTombstone(original, c, "tenant-a", cutoff, time.Time{})
	if err != nil || !changed {
		t.Fatal("expiry boundary was not tombstoned", err)
	}
	want := original
	want.Version++
	want.AuthorityVersion++
	want.RootVersion++
	want.Status, want.Grant = apikey.KeyRevoked, []string{}
	if !reflect.DeepEqual(got, want) || original.Status != apikey.KeyActive || len(original.Grant) != 1 {
		t.Fatal("expiry cleanup changed ownership, lineage, expiry or caller data")
	}
	if _, changed, err := expiredTombstone(got, c, "tenant-a", cutoff, time.Time{}); err != nil || changed {
		t.Fatal("existing terminal tombstone mutated twice", err)
	}
	for _, offset := range []time.Duration{-time.Microsecond, -time.Hour} {
		if _, changed, err := expiredTombstone(original, c, "tenant-a", cutoff.Add(offset), time.Time{}); err != nil || changed {
			t.Fatal("future key was changed", err)
		}
	}
	if _, changed, err := expiredTombstone(original, c, "other-tenant", cutoff, time.Time{}); err == nil || changed {
		t.Fatal("cross-tenant cleanup admitted")
	}
	for _, field := range []string{"key", "authority", "root"} {
		bad := original
		switch field {
		case "key":
			bad.Version = ^uint64(0)
		case "authority":
			bad.AuthorityVersion, bad.RootVersion = ^uint64(0), ^uint64(0)
		case "root":
			bad.RootVersion = ^uint64(0)
		}
		if _, changed, err := expiredTombstone(bad, c, "tenant-a", cutoff, time.Time{}); err == nil || changed {
			t.Fatal("overflowing expiry transition admitted", field)
		}
	}
}

func TestDeleteExpiredCursorFreezesScopeCutoffAndExactPosition(t *testing.T) {
	c, record := recordFixture(t)
	profiles := []apikey.Configuration{c}
	keys := expiryCursorKeys{current: 7, retained: map[uint32][32]byte{7: {1}}}
	scope := expiryCursorScope("tenant-a", "administrator-a", profiles, "api-key-policy", 9)
	position := expiryPosition{ConfigurationID: c.Spec().ID, After: record.ID, Cutoff: record.ExpiresAt}
	wire, err := encodeExpiryCursor(scope, position, keys)
	if err != nil || len(wire) > 512 {
		t.Fatal("bounded continuation unavailable", err)
	}
	got, err := decodeExpiryCursor(wire, scope, record.ExpiresAt, profiles, keys)
	if err != nil || got != position {
		t.Fatal("cursor changed original cutoff or position", err)
	}
	for _, foreign := range [][32]byte{
		expiryCursorScope("other-tenant", "administrator-a", profiles, "api-key-policy", 9),
		expiryCursorScope("tenant-a", "other-administrator", profiles, "api-key-policy", 9),
		expiryCursorScope("tenant-a", "administrator-a", profiles, "other-policy", 9),
		expiryCursorScope("tenant-a", "administrator-a", profiles, "api-key-policy", 10),
	} {
		if _, err := decodeExpiryCursor(wire, foreign, record.ExpiresAt, profiles, keys); err == nil {
			t.Fatal("foreign cursor scope admitted")
		}
	}
	if _, err := decodeExpiryCursor(wire, scope, record.ExpiresAt.Add(-time.Microsecond), profiles, keys); err == nil {
		t.Fatal("future expiry cutoff admitted")
	}
	for _, invalid := range []string{wire + "=", strings.Repeat("a", 513), "not-a-cursor"} {
		if _, err := decodeExpiryCursor(invalid, scope, record.ExpiresAt, profiles, keys); err == nil {
			t.Fatal("malformed cursor admitted")
		}
	}
	raw, _ := base64.RawURLEncoding.DecodeString(wire)
	for i := range raw {
		tampered := append([]byte(nil), raw...)
		tampered[i] ^= 1
		if _, err := decodeExpiryCursor(base64.RawURLEncoding.EncodeToString(tampered), scope, record.ExpiresAt.Add(time.Hour), profiles, keys); err == nil {
			t.Fatal("modified original cutoff/position/authentication accepted", i)
		}
	}
	rotated := expiryCursorKeys{current: 8, retained: map[uint32][32]byte{7: {1}, 8: {2}}}
	if got, err := decodeExpiryCursor(wire, scope, record.ExpiresAt, profiles, rotated); err != nil || got != position {
		t.Fatal("retained original cursor stopped working after key rotation", err)
	}
	for _, retired := range []expiryCursorKeys{{current: 8, retained: map[uint32][32]byte{8: {2}}}, {current: 7, retained: map[uint32][32]byte{7: {2}}}} {
		if _, err := decodeExpiryCursor(wire, scope, record.ExpiresAt, profiles, retired); err == nil {
			t.Fatal("retired or replaced cursor-key version failed open")
		}
	}
	spec := c.Spec()
	spec.ID = strings.Repeat("c", 128)
	c, err = apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	position.ConfigurationID, position.After = spec.ID, apikey.KeyID(strings.Repeat("k", 128))
	wire, err = encodeExpiryCursor(scope, position, keys)
	if err != nil || len(wire) > 512 {
		t.Fatal("maximum supported identifiers exceeded cursor bound", err)
	}
}

func TestDeleteExpiredNeverMutatesNoExpiryOrForeignOrganizationLineage(t *testing.T) {
	c, record := recordFixture(t)
	spec := c.Spec()
	spec.Algorithm, spec.State, spec.AllowLegacyNoExpiry = apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly, true
	c, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	record.ExpiresAt = time.Time{}
	record.Owner, err = apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerOrganization, OrganizationID: "organization-a", Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	got, changed, err := expiredTombstone(record, c, "tenant-a", record.CreatedAt.Add(365*24*time.Hour), time.Time{})
	if err != nil || changed || !reflect.DeepEqual(got, record) {
		t.Fatal("no-expiry organization key changed", err)
	}
	record.ExpiresAt = record.CreatedAt.Add(time.Hour)
	got, changed, err = expiredTombstone(record, c, "tenant-a", record.ExpiresAt, time.Time{})
	if err != nil || !changed || got.Owner != record.Owner || got.PreviousID != record.PreviousID || got.RootID != record.RootID {
		t.Fatal("organization expiry fabricated a human owner or changed lineage", err)
	}
}

func TestDeleteExpiredRejectsAbsentNativeOwnersWithoutACommand(t *testing.T) {
	for _, service := range []*Service{nil, {}} {
		out, err := service.DeleteExpired(context.Background(), apikey.DeleteExpiredRequest{})
		if !errors.Is(err, apikey.ErrInvalid) || out.Receipt.Binding.CommandID != "" || out.Deleted != 0 || out.NextCursor != "" {
			t.Fatal("absent cleanup owner fabricated an original command")
		}
	}
}

func TestDeleteExpiredRetainedResultIsCanonicalAndBoundToTheOriginalBatch(t *testing.T) {
	x := creationFixture(t)
	op := deleteExpiredOperation()
	x.Binding.OperationID, x.Binding.SchemaID, x.Binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	x.Binding.RecordID = string(x.Binding.CommandID)
	bound, err := json.Marshal(storedBinding(x.Binding))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(expiryEffect{Schema: 1, Deleted: 0, NextCursor: "retained-position"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeExpiryEffect(x.Binding, bound, wire)
	if err != nil || got.Deleted != 0 || got.NextCursor != "retained-position" {
		t.Fatal("zero-result original page lost its exact continuation", err)
	}
	for _, malformed := range [][]byte{
		nil, []byte("{}"), append(append([]byte(nil), wire...), ' '),
		[]byte(`{"Schema":2,"Deleted":0,"NextCursor":"retained-position"}`),
		[]byte(`{"Schema":1,"Deleted":501,"NextCursor":""}`),
		[]byte(`{"Schema":1,"Deleted":1,"NextCursor":"","Secret":"forbidden"}`),
		[]byte(strings.Repeat("x", 2049)),
	} {
		if _, err := decodeExpiryEffect(x.Binding, bound, malformed); err == nil {
			t.Fatal("malformed original result accepted")
		}
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.TenantID = "other-tenant" },
		func(b *identity.CommandBinding) { b.UserID, b.ActorID = "other-user", "other-user" },
		func(b *identity.CommandBinding) { b.RecordID = "fabricated-key" },
		func(b *identity.CommandBinding) { b.OperationID = "identity.apikey.delete" },
	} {
		foreign := x.Binding
		change(&foreign)
		if _, err := decodeExpiryEffect(foreign, bound, wire); err == nil {
			t.Fatal("foreign result scope accepted")
		}
	}
}

// A key at the retained revision expires at the retained cutoff when its own
// deadline is later, and keeps its own deadline when that comes first.
func TestDeleteExpiredUsesTheRetainedCutoffAsExpiry(t *testing.T) {
	c, record := recordFixture(t)
	until := record.CreatedAt.Add(time.Minute)
	if record.ExpiresAt.IsZero() || !until.Before(record.ExpiresAt) {
		t.Fatal("fixture deadline is not after the retained cutoff")
	}
	if _, changed, err := expiredTombstone(record, c, "tenant-a", until, time.Time{}); err != nil || changed {
		t.Fatal("a key expired before its own deadline without a retained cutoff", err)
	}
	if _, changed, err := expiredTombstone(record, c, "tenant-a", until.Add(-time.Microsecond), until); err != nil || changed {
		t.Fatal("a retained key expired before the retained cutoff", err)
	}
	got, changed, err := expiredTombstone(record, c, "tenant-a", until, until)
	if err != nil || !changed || got.Status != apikey.KeyRevoked || len(got.Grant) != 0 || got.Version != record.Version+1 {
		t.Fatal("a retained key past the retained cutoff was not tombstoned", err)
	}
	if _, changed, err := expiredTombstone(record, c, "tenant-a", record.ExpiresAt.Add(-time.Microsecond), record.ExpiresAt.Add(time.Hour)); err != nil || changed {
		t.Fatal("a later retained cutoff shortened nothing but expired the key early", err)
	}
}

//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Reuse native configured request-key preparation and committed replacement
// custody. This proves continuity after supported committed-input disposal,
// not unclaimed-retirement qualification or complete output inventory.
// These are known mapping hints, not proof of generated-output presence or
// Password cryptography, and they cannot authorize exact-original attribution.
func TestUserAnonymizePasswordChangeOutputMappingCandidatesNativeInputDisposal(t *testing.T) {
	f := unclaimedPasswordChangeRetirementNativeDatabase(t)
	selection := UserAnonymizePasswordChangeOutputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
	read := func() UserAnonymizePasswordChangeOutputMappingCandidates {
		t.Helper()
		tx := f.begin(t)
		before := f.snapshot(t, tx)
		got, err := f.coordinator.ListUserAnonymizePasswordChangeOutputMappingCandidates(f.ctx, tx, f.scope, selection, UserAnonymizePasswordChangeOutputMappingCursor{}, 32)
		if err != nil || got.Held || got.More || got.Next.position != nil || len(got.Originals) != 2 || !slices.Contains(got.Originals, f.original) || !slices.Contains(got.Originals, f.committed) {
			t.Fatal("native configured mappings did not remain bounded original hints", got, err)
		}
		if f.snapshot(t, tx) != before {
			t.Fatal("mapping discovery changed original custody or pending admission")
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := read()
	tx := f.begin(t)
	inputSelection := UserAnonymizePasswordChangeInputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
	if got, err := StageUserAnonymizePasswordChangeInputErasure(f.ctx, tx, f.scope, f.committed, inputSelection); err != nil || got.Status != UserAnonymizePasswordChangeInputStaged {
		t.Fatal("native authorized input disposal failed", got, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := read(); !slices.Equal(got.Originals, before.Originals) {
		t.Fatal("authorized input disposal lost immutable mapping candidates")
	}
	// Close discovery before any claim-before-root point operation. Discovery
	// does not install attribution history or turn an unclaimed hint into output.
	tx = f.begin(t)
	if got, err := StageUserAnonymizePasswordChangeOutputLegacyAttribution(f.ctx, tx, f.scope, f.original, selection); got != 0 || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("mapping hint granted output attribution or absence", got, err)
	}
}

func TestUserAnonymizePasswordChangeOutputMappingCandidatesNativeCursorAndHold(t *testing.T) {
	d := passwordChangeDiscoveryNativeDatabase(t, 19, 16, nil)
	f := d.fixture
	selection := UserAnonymizePasswordChangeOutputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
	tx := f.begin(t)
	first, err := f.coordinator.ListUserAnonymizePasswordChangeOutputMappingCandidates(f.ctx, tx, f.scope, selection, UserAnonymizePasswordChangeOutputMappingCursor{}, 1)
	if err != nil || !first.More || len(first.Originals) != 1 || first.Next.position == nil {
		t.Fatal("first raw native page", first, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if raw, err := json.Marshal(first.Next); raw != nil || err == nil {
		t.Fatal("cursor serialized private position")
	}
	if raw, err := first.Next.MarshalText(); raw != nil || err == nil {
		t.Fatal("cursor serialized private position as text")
	}
	if got := fmt.Sprintf("%+v %#v", first.Next, first); strings.Contains(got, string(first.Originals[0])) || !strings.Contains(got, "redacted") {
		t.Fatal("native cursor diagnostics exposed custody")
	}
	var originals []identity.CommandID
	originals = append(originals, first.Originals...)
	next := first.Next
	for range 32 {
		tx = f.begin(t)
		page, err := f.coordinator.ListUserAnonymizePasswordChangeOutputMappingCandidates(f.ctx, tx, f.scope, selection, next, 2)
		if err != nil || page.Held {
			t.Fatal("native continuation", page, err)
		}
		originals = append(originals, page.Originals...)
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
		if !page.More {
			break
		}
		next = page.Next
	}
	if len(originals) != 21 {
		t.Fatal("bounded continuation omitted or repeated native mappings", len(originals))
	}
	for _, change := range []func(*Coordinator){
		func(c *Coordinator) {
			config := *c.requestKeys
			config.Namespace = "different-configured-namespace"
			c.requestKeys = &config
		},
		func(c *Coordinator) {
			config := *c.requestKeys
			config.lookupKey = func() [32]byte { return [32]byte{99} }
			c.requestKeys = &config
		},
	} {
		changed := *f.coordinator
		change(&changed)
		tx = f.begin(t)
		page, err := changed.ListUserAnonymizePasswordChangeOutputMappingCandidates(f.ctx, tx, f.scope, selection, first.Next, 2)
		if err == nil || len(page.Originals) != 0 || page.More || page.Held || page.Next.position != nil {
			t.Fatal("foreign configuration reused native cursor", page, err)
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	tx = f.begin(t)
	if _, err := tx.Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	trace := &passwordChangeMappingDiscoveryTrace{Tx: tx}
	page, err := f.coordinator.ListUserAnonymizePasswordChangeOutputMappingCandidates(f.ctx, trace, f.scope, selection, first.Next, 2)
	if err != nil || !page.Held || page.More || len(page.Originals) != 0 || page.Next.position != nil || trace.mappingReads != 0 {
		t.Fatal("hold did not precede mapping/storage inspection", page, err)
	}
}

func TestUserAnonymizePasswordChangeOutputMappingCandidatesNativeRawPageBeforeQualification(t *testing.T) {
	f := unclaimedPasswordChangeRetirementNativeDatabase(t, func(f unclaimedPasswordChangeRetirementNativeFixture) {
		// Ordinary historical mappings without preparation are not enrolled
		// by discovery. Their PK positions still consume the bounded page.
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 SELECT source.namespace,source.tenant_id,source.actor_id,source.actor_kind,source.method,source.route_id,
 decode(lpad(to_hex(n),64,'0'),'hex'),decode(lpad(to_hex(n),32,'0'),'hex'),source.fingerprint,source.fingerprint_key_version,source.safe_fields
 FROM generate_series(1,3) n CROSS JOIN identity.request_key_mappings source WHERE source.command_id=$1`, f.key); err != nil {
			t.Fatal("prepare ordinary historical unprepared mappings", err)
		}
	})
	selection := UserAnonymizePasswordChangeOutputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
	tx := f.begin(t)
	first, err := f.coordinator.ListUserAnonymizePasswordChangeOutputMappingCandidates(f.ctx, tx, f.scope, selection, UserAnonymizePasswordChangeOutputMappingCursor{}, 2)
	if err != nil || len(first.Originals) != 0 || !first.More || first.Next.position == nil {
		t.Fatal("qualification filtered before bounding the raw mapping page", first, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	tx = f.begin(t)
	last, err := f.coordinator.ListUserAnonymizePasswordChangeOutputMappingCandidates(f.ctx, tx, f.scope, selection, first.Next, 32)
	if err != nil || len(last.Originals) != 2 || last.More || !slices.Contains(last.Originals, f.original) || !slices.Contains(last.Originals, f.committed) {
		t.Fatal("empty qualified page lost later native mappings", last, err)
	}
}

type passwordChangeMappingDiscoveryTrace struct {
	pgx.Tx
	mappingReads int
}

func (tx *passwordChangeMappingDiscoveryTrace) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	if strings.Contains(query, "identity.request_key_mappings") {
		tx.mappingReads++
	}
	return tx.Tx.Query(ctx, query, args...)
}
func (tx *passwordChangeMappingDiscoveryTrace) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if strings.Contains(query, "identity.request_key_namespaces") || strings.Contains(query, "identity.request_key_mappings") {
		tx.mappingReads++
	}
	return tx.Tx.QueryRow(ctx, query, args...)
}

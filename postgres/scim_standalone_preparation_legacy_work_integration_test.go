//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestSCIMStandalonePreparationLegacyWorkSnapshot(t *testing.T) {
	ctx, pool, base := newSCIMLegacyPresenceStore(t)
	namespace := "scim-" + strings.Repeat("a", 42) + "A-managed-patch-v1"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 VALUES($1,decode(repeat('01',32),'hex'))`, namespace); err != nil {
		t.Fatal(err)
	}
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "legacy-tenant", 1, "service-account", "PATCH", scimStandalonePatchRoute, false, true)
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "foreign-tenant", 2, "service-account", "PATCH", scimStandalonePatchRoute, false, true)
	seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "known-tenant", 3, "service-account", "PATCH", scimStandalonePatchRoute, true, true)

	open := func(t *testing.T, tenant identity.TenantID, operation, phase string) Work {
		t.Helper()
		w, _, command := scimStandalonePreparationLegacyTestWork(t, operation)
		spec, _ := command.Feature()
		spec.Binding.TenantID = tenant
		command = featureCodecCommand(t, spec)
		w.state.binding, w.state.execution.reservation.plan.binding = spec.Binding, spec.Binding
		w.state.featureApplyCommand = &command
		if phase == "commit" {
			w.state.featureApplying, w.state.featureApplyCommand = false, nil
			w.state.featureCommitting, w.state.featureCommitCommand = true, &command
		}
		tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		w.state.tx = tx
		w.state.ctx, w.state.cancel = context.WithCancel(ctx)
		t.Cleanup(func() { invalidateWork(w) })
		return w
	}
	read := func(t *testing.T, w Work) (bool, error) {
		t.Helper()
		command := w.state.featureApplyCommand
		if w.state.featureCommitting {
			command = w.state.featureCommitCommand
		}
		return scimStandalonePreparationLegacyWorkAPI(t, w).ReadSCIMStandalonePatchLegacyPreparationPresence(ctx, w.state.featureInvocation, *command)
	}

	for _, operation := range []string{"settle", "scim-ack"} {
		t.Run(operation+"/missing-access-path", func(t *testing.T) {
			w := open(t, "legacy-tenant", operation, "apply")
			present, err := read(t, w)
			if present || !errors.Is(err, identity.UnavailableError{}) || w.state.failed == nil || w.state.rows != nil {
				t.Fatal("missing access path asserted custody, retained rows or left Work usable", err)
			}
		})
	}
	history, err := (SCIMStandalonePreparationLegacyPresenceMigrationSource{Base: base, Version: 20}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install existing catalog-gated legacy access path", err)
	}
	before := snapshotSCIMLegacyPresenceMappings(t, ctx, pool)
	for _, operation := range []string{"settle", "scim-ack"} {
		for _, phase := range []string{"apply", "commit"} {
			t.Run("active-cursor/"+operation+"/"+phase, func(t *testing.T) {
				w := open(t, "legacy-tenant", operation, phase)
				rows, err := w.Query(ctx, `SELECT true`)
				if err != nil {
					t.Fatal("open the earlier Work cursor", err)
				}
				defer rows.Close()
				alias := w
				present, readErr := read(t, w)
				var invalid identity.InvalidInputError
				if present || !errors.As(readErr, &invalid) || invalid.Field != "work" {
					t.Fatal("active cursor rejection lost its original InvalidInput classification", present, readErr)
				}
				rows.Close()
				if _, err := alias.Scope(); err == nil || !errors.Is(err, readErr) {
					t.Fatal("closing the earlier cursor restored rejected Work or changed its error", err)
				}
				if present, err := read(t, alias); present || !errors.Is(err, readErr) {
					t.Fatal("another read escaped the shared Work failure", present, err)
				}
			})
			for _, test := range []struct {
				tenant identity.TenantID
				want   bool
			}{
				{"legacy-tenant", true}, {"known-tenant", false}, {"absent-tenant", false},
			} {
				t.Run(operation+"/"+phase+"/"+string(test.tenant), func(t *testing.T) {
					w := open(t, test.tenant, operation, phase)
					for range 2 {
						present, err := read(t, w)
						if err != nil || present != test.want || w.state.rows != nil || w.state.failed != nil {
							t.Fatal("Work did not preserve its tenant's exact bounded custody result", present, err)
						}
					}
				})
			}
		}
	}
	if snapshotSCIMLegacyPresenceMappings(t, ctx, pool) != before {
		t.Fatal("Work read changed retained native custody")
	}
	t.Run("same-Work-snapshot", func(t *testing.T) {
		w := open(t, "snapshot-tenant", "settle", "apply")
		if present, err := read(t, w); present || err != nil {
			t.Fatal("empty Work snapshot did not report absence", err)
		}
		seedSCIMLegacyPresenceMapping(t, ctx, pool, namespace, "snapshot-tenant", 4, "service-account", "PATCH", scimStandalonePatchRoute, false, true)
		if present, err := read(t, w); present || err != nil {
			t.Fatal("Work read escaped the existing transaction snapshot", err)
		}
		if err := w.state.tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		later := open(t, "snapshot-tenant", "settle", "apply")
		if present, err := read(t, later); !present || err != nil {
			t.Fatal("later Work snapshot missed retained custody", err)
		}
	})
}

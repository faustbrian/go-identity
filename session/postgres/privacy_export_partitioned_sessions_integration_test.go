//go:build integration

package postgres

import (
	"encoding/json"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// Uses the installed native schema and the native record codec, including
// retained expired/revoked records. Admission and encrypted staged Work are
// separately owned by the kernel; this is the native projection boundary.
func TestPartitionedPrivacySessionExportNativeRows(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	_, guest := anonymousSessionMappingFixture(t)
	ordinary := testSession(t)
	for i, record := range []session.Session{ordinary, guest} {
		spec, err := record.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		spec.SessionID = "archived-" + []string{"ordinary", "anonymous"}[i]
		spec.Lookup.Sum = [32]byte{byte(i + 1)}
		vector, _ := spec.Authority.Bindings()
		keys, err := SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, spec.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		vector.Session.ScopeKey = keys.Session
		spec.Authority, err = session.NewAuthoritySnapshot(vector)
		if err != nil {
			t.Fatal(err)
		}
		record, err = session.NewSession(spec)
		if err != nil {
			t.Fatal(err)
		}
		payload, expiry, err := encodeRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1) ON CONFLICT DO NOTHING`, string(spec.TenantID), string(spec.UserID)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,$4,'active',$5) ON CONFLICT DO NOTHING`, string(spec.TenantID), spec.FamilyID, string(spec.UserID), spec.FamilyVersion, spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5,$6,'revoked',$7,$8,$9,$10)`, string(spec.TenantID), spec.SessionID, string(spec.UserID), spec.FamilyID, spec.Version, spec.FamilyVersion, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, payload); err != nil {
			t.Fatal(err)
		}
	}
	query := partitionedPrivacySessionExportSQL(`"session_store"`)
	read := func(t *testing.T, tenant, user string, anonymous bool) ([]privacySessionExportRow, error) {
		t.Helper()
		rows, err := pool.Raw().Query(ctx, query, tenant, user, int32(privacySessionExportMaxRows+1))
		if err != nil {
			return nil, err
		}
		return readPartitionedPrivacySessionExportRows(rows, anonymous)
	}
	for _, anonymous := range []bool{false, true} {
		got, err := read(t, "tenant-a", "user-a", anonymous)
		want := "archived-ordinary"
		if anonymous {
			want = "archived-anonymous"
		}
		if err != nil || len(got) != 1 || got[0].id != want {
			t.Fatal("retained native sessions not disjoint", anonymous, len(got), err)
		}
		wire, err := encodePrivacySessionExportRows(got)
		var portable []map[string]any
		if err != nil || json.Unmarshal(wire, &portable) != nil || len(portable) != 1 || len(portable[0]) != 4 {
			t.Fatal("portable projection leaked or lost fields", err)
		}
		for _, scope := range [][2]string{{"tenant-a", "empty"}, {"foreign", "user-a"}} {
			if got, err := read(t, scope[0], scope[1], anonymous); err != nil || len(got) != 0 {
				t.Fatal("empty or foreign subject leaked data", err)
			}
		}
	}
	var aggregate int
	rows, err := pool.Raw().Query(ctx, privacySessionExportSQL(`"session_store"`), "tenant-a", "user-a", int32(privacySessionExportMaxRows+1))
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		aggregate++
	}
	rows.Close()
	if rows.Err() != nil || aggregate != 2 {
		t.Fatal("legacy aggregate no longer includes both kinds", rows.Err())
	}
	for _, invalid := range []string{`null`, `0`, `6`, `"2"`, `2.0`, `{}`} {
		t.Run("invalid-kind-"+invalid, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `UPDATE session_store.sessions SET record=jsonb_set(record,'{Authentication,Kind}',$1::jsonb) WHERE session_id='archived-anonymous'`, invalid); err != nil {
				t.Fatal(err)
			}
			for _, anonymous := range []bool{false, true} {
				rows, err := tx.Query(ctx, query, "tenant-a", "user-a", int32(privacySessionExportMaxRows+1))
				if err != nil {
					t.Fatal(err)
				}
				if got, err := readPartitionedPrivacySessionExportRows(rows, anonymous); err == nil || got != nil {
					t.Fatal("malformed opposite-owner row became data/absence", anonymous, err)
				}
			}
		})
	}
}

func TestPartitionedPrivacySessionExportQueryPlan(t *testing.T) {
	testPrivacySessionExportQueryPlan(t, true)
}
